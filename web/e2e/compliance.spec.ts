import { expect, test, type Page } from "@playwright/test";
import { seed, signIn } from "./helpers";

const APP = "http://localhost:3100";
const PDF = Buffer.from("%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n");

test.describe.configure({ mode: "serial" });

async function openAssessment(page: Page) {
  await page.goto("/compliance");
  await page.getByRole("button", { name: "Start a new assessment" }).click();
  await expect(page.getByRole("heading", { name: /Readiness assessment #/ })).toBeVisible();
}
const card = (page: Page, title: string) => page.locator('li[id^="c-"]').filter({ has: page.getByText(title, { exact: true }) });

test.describe("readiness (company admin)", () => {
  test("choose frameworks, start an assessment, answer questions and watch the scores", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/compliance");
    await expect(page.getByRole("heading", { name: "Readiness", exact: true })).toBeVisible();
    await expect(page.getByText(/not legal advice and not a certification/i).first()).toBeVisible();
    for (const f of ["baseline", "gdpr", "uk_gdpr", "us_privacy", "india"]) await page.locator(`#fw-${f}`).uncheck();   // another spec may have saved some
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("Choose at least one framework");
    for (const f of ["baseline", "gdpr", "india"]) await page.locator(`#fw-${f}`).check();
    await page.getByLabel(/Main country/).fill("Narnia!");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("country code");
    for (const f of ["baseline", "gdpr", "india"]) await page.locator(`#fw-${f}`).check();      // nothing was saved, so tick again
    await page.getByLabel(/Main country/).fill("in");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("Saved. New assessments")).toBeVisible();
    await expect(page.getByText("Content not yet reviewed by a lawyer").first()).toBeVisible();

    await openAssessment(page);
    await expect(page.getByText(/Overall readiness \(advisory\): 0%/)).toBeVisible();
    const owner = card(page, "Named owner for security and privacy");
    await owner.getByLabel("Yes for Named owner for security and privacy").check();
    await owner.getByLabel(/Notes/).fill("Our COO");
    await owner.getByRole("button", { name: /Save answer/ }).click();
    await expect(page.getByText("Answer saved.")).toBeVisible();
    await expect(page.getByText(/Overall readiness \(advisory\): [1-9]/)).toBeVisible();
    await expect(page.getByTestId("area-scores").getByRole("listitem").filter({ hasText: "Governance" })).toContainText(/[1-9][0-9]*%/);   // the same answer shows in its own area
    await expect(page.getByTestId("area-scores").getByRole("listitem").filter({ hasText: "Devices" })).toContainText("0%");

    const na = card(page, "Written security policy");
    await na.getByLabel("Not applicable for Written security policy").check();
    await na.getByRole("button", { name: /Save answer/ }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("Say why this does not apply");
    await card(page, "Written security policy").getByLabel("Not applicable for Written security policy").check();
    await card(page, "Written security policy").getByLabel(/Notes/).fill("Sole trader, no staff");
    await card(page, "Written security policy").getByRole("button", { name: /Save answer/ }).click();
    await expect(page.getByText("Answer saved.")).toBeVisible();

    await card(page, "Named owner for security and privacy").getByRole("button", { name: /Clear answer/ }).click();
    await expect(page.getByText("Answer cleared.")).toBeVisible();
    await expect(page.getByText(/Overall readiness \(advisory\): 0%/)).toBeVisible();

    // a framework filter narrows the questions
    await page.getByLabel("Framework").selectOption("india");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(page.getByText("Notice and consent", { exact: true })).toBeVisible();
    await expect(page.getByText("Named owner for security and privacy")).toHaveCount(0);
  });

  test("suggested answers are shown first and only saved when accepted", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/compliance");
    await page.getByRole("link", { name: /Assessment #/ }).first().click();
    await page.getByRole("button", { name: "Check my systems" }).click();
    await expect(page.getByText(/Suggested: Partly\. Your identity provider reports 45 of 50 accounts/)).toBeVisible();
    await expect(page.getByRole("status").getByText("Log retention", { exact: true })).toBeVisible();           // its text depends on Cloud Watchdog's state
    const mfa = card(page, "Multi-factor sign-in for everyone");
    await expect(mfa.getByText("Suggested automatically")).toHaveCount(0);            // nothing saved yet
    await page.getByRole("button", { name: /Use this answer for Multi-factor sign-in/ }).click();
    await expect(page.getByText("Suggested answer saved.")).toBeVisible();
    await expect(card(page, "Multi-factor sign-in for everyone").getByText(/Suggested automatically: Your identity provider reports 45 of 50/)).toBeVisible();
    await expect(card(page, "Multi-factor sign-in for everyone").getByLabel("Partly for Multi-factor sign-in for everyone")).toBeChecked();
  });

  test("evidence: upload, download, reject infected and wrong types, delete", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/compliance");
    await page.getByRole("link", { name: /Assessment #/ }).first().click();
    const c = () => card(page, "Named owner for security and privacy");
    const upload = async (name: string, buffer: Buffer, notice: string) => {
      await c().locator('input[type="file"]').setInputFiles({ name, mimeType: "application/pdf", buffer });
      await c().getByRole("button", { name: /^Upload/ }).click();
      await page.waitForURL(new RegExp(`notice=${notice}`));
    };
    await upload("Org chart.pdf", PDF, "uploaded");
    await expect(page.getByText("File uploaded and scanned.")).toBeVisible();
    const link = c().getByRole("link", { name: "Org chart.pdf" });
    await expect(link).toBeVisible();
    const res = await page.request.get((await link.getAttribute("href"))!);
    expect(res.status()).toBe(200);
    expect(res.headers()["content-disposition"]).toContain("attachment");
    expect(Buffer.from(await res.body()).toString()).toBe(PDF.toString());

    await upload("virus.pdf", Buffer.from("%PDF-1.7 EICAR-TEST"), "upload_virus");
    await expect(page.locator("main").getByRole("alert")).toContainText("rejected by the virus scan");
    await upload("report.pdf", Buffer.from("MZ\x90\x00 this is not a pdf at all"), "upload_type");
    await expect(page.locator("main").getByRole("alert")).toContainText("Only PDF, PNG, JPEG");
    await expect(c().getByRole("link")).toHaveCount(1);                                // only the good file is stored

    await c().getByRole("button", { name: /Delete Org chart/ }).click();
    await expect(page.getByText("File deleted.")).toBeVisible();
    await expect(c().getByText("None yet.")).toBeVisible();
  });

  test("uploads from another site are refused", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/compliance");
    await page.getByRole("link", { name: /Assessment #/ }).first().click();
    await page.waitForURL(/compliance\/\d+/);
    const id = page.url().match(/compliance\/(\d+)/)![1];
    const body = { multipart: { control: "gov-owner", file: { name: "x.pdf", mimeType: "application/pdf", buffer: PDF } } };
    expect((await page.request.post(`/compliance/${id}/evidence`, { ...body, headers: { origin: "https://evil.example.com" }, maxRedirects: 0 })).status()).toBe(403);
    expect((await page.request.post(`/compliance/${id}/evidence`, { ...body, maxRedirects: 0 })).status()).toBe(403);
    const ok = await page.request.post(`/compliance/${id}/evidence`, { ...body, headers: { origin: APP }, maxRedirects: 0 });
    expect(ok.status()).toBe(303);
    expect(ok.headers()["location"]).toContain("notice=uploaded");
  });

  test("PDF report downloads, then archiving makes the assessment read-only", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/compliance");
    await page.getByRole("link", { name: /Assessment #/ }).first().click();
    await page.waitForURL(/compliance\/\d+/);
    const id = page.url().match(/compliance\/(\d+)/)![1];
    const pdf = await page.request.get(`/compliance/${id}/report`);
    expect(pdf.status()).toBe(200);
    expect(pdf.headers()["content-type"]).toBe("application/pdf");
    expect((await pdf.body()).subarray(0, 5).toString()).toBe("%PDF-");
    await page.getByRole("button", { name: "Archive this assessment" }).click();
    await expect(page.getByText("Assessment archived.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Save answer for Named owner for security and privacy" })).toBeDisabled();
    await expect(page.getByRole("button", { name: "Check my systems" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Upload/ })).toHaveCount(0);
    const blocked = await page.request.post(`/compliance/${id}/evidence`, { multipart: { control: "gov-owner", file: { name: "x.pdf", mimeType: "application/pdf", buffer: PDF } }, headers: { origin: APP }, maxRedirects: 0 });
    expect(blocked.headers()["location"]).toContain("notice=archived");
  });

  test("employees, other companies and the module switch", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/compliance");
    await expect(page.locator("main").getByRole("status")).toContainText("company administrators");
    await expect(page.getByRole("link", { name: "Readiness" })).toHaveCount(0);
    expect((await page.request.get("/compliance/1/report")).status()).toBe(403);
    expect((await page.request.get("/compliance/files/1")).status()).toBe(403);
    await page.context().clearCookies();
    await signIn(page, "admin@globex.test", "/compliance");
    await expect(page.locator("main").getByRole("status")).toContainText("not switched on");
    expect(seed().globex.id).not.toBe(seed().acme.id);
  });
});
