import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

const mailFile = path.join(import.meta.dirname, ".tmp", "last-mail.txt");
const ADMIN = { "X-Admin-Token": "e2e-admin-token" };

test.describe("leaked password alerts (company admin)", () => {
  test("add and verify a domain, scan, then see and acknowledge the exposure", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/security");
    await expect(page.getByRole("heading", { name: "Leaked password alerts" })).toBeVisible();
    await expect(page.getByText(/not a guarantee/i).first()).toBeVisible();

    // a domain without the DNS record explains what to publish and does not verify
    await page.getByLabel("Add a domain").fill("nodns-leaky-e2e.com");
    await page.getByRole("button", { name: "Add domain" }).click();
    await expect(page.getByText("Domain added.")).toBeVisible();
    const row = page.getByRole("listitem").filter({ hasText: "nodns-leaky-e2e.com" });
    await expect(row.getByText("_it-helpdesk-verify.nodns-leaky-e2e.com")).toBeVisible();
    await expect(row.getByText(/it-helpdesk-verify=/).last()).toBeVisible();
    await row.getByRole("button", { name: /Check now/ }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("could not find the DNS record");
    await row.getByRole("button", { name: /Remove/ }).click();
    await expect(page.getByText("Domain removed.")).toBeVisible();

    // bad input is rejected with a friendly message
    await page.getByLabel("Add a domain").fill("not a domain");
    await page.getByRole("button", { name: "Add domain" }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("public domain");

    // a verifiable domain works end to end
    await page.getByLabel("Add a domain").fill("leaky-e2e.com");
    await page.getByRole("button", { name: "Add domain" }).click();
    await page.getByRole("button", { name: /Check now/ }).click();
    await expect(page.getByText("Domain verified.")).toBeVisible();
    await expect(page.getByText("Verified", { exact: true })).toBeVisible();

    const run = await fetch(`${API}/admin/leaks/run`, { method: "POST", headers: ADMIN });
    expect(run.ok).toBeTruthy();
    await page.goto("/security");
    const table = page.getByRole("table", { name: /known data breaches/i });
    await expect(table).toContainText("jane@leaky-e2e.com");
    await expect(table).toContainText("Adobe");
    await expect(table).toContainText("High");
    expect(await page.content()).not.toMatch(/hunter2|password123/);
    await page.getByRole("button", { name: /Acknowledge Adobe/ }).click();
    await expect(page.getByText("Marked as acknowledged.")).toBeVisible();
    await expect(table.getByText("Acknowledged")).toBeVisible();

    await page.getByLabel("Status").selectOption("new");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(page.getByText("No exposures match those filters.")).toBeVisible();
  });

  test("settings can be saved; sign-out is only kept together with resets", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/security");
    await page.getByLabel(/sign the employee out/i).check();
    await page.getByLabel(/ask the employee’s manager/i).uncheck();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expect(page.getByText("Settings saved.")).toBeVisible();
    await expect(page.getByLabel(/sign the employee out/i)).not.toBeChecked();
    await page.getByLabel(/ask the employee’s manager/i).check();
    await page.getByLabel(/sign the employee out/i).check();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expect(page.getByLabel(/sign the employee out/i)).toBeChecked();
  });

  test("the exposure is on the Leaked passwords page and no helpdesk ticket is made for it", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/security");
    await expect(page.locator("main").getByText(/jane@leaky-e2e\.com/).first()).toBeVisible();
    await page.goto("/tickets?category=security_alert");
    await expect(page.locator("main").getByText(/jane@leaky-e2e\.com/)).toHaveCount(0);
  });

  test("employees and other companies do not get the page; the nav hides it", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/security");
    await expect(page.locator("main").getByRole("status")).toContainText("company administrators");
    await expect(page.getByRole("link", { name: "Leaked passwords" })).toHaveCount(0);
    await page.context().clearCookies();
    await signIn(page, "admin@globex.test", "/security");
    await expect(page.locator("main").getByRole("status")).toContainText("not switched on");
    expect(seed().globex.id).not.toBe(seed().acme.id);
  });
});

test.describe("free breach check (public)", () => {
  test("no sign-in needed: confirm by email link, see count and band only", async ({ page }) => {
    fs.rmSync(mailFile, { force: true });
    await page.goto("/free-scan");
    await expect(page.getByRole("heading", { name: "Free work-email breach check" })).toBeVisible();
    await expect(page.getByText(/legal review/i)).toBeVisible();     // consent text shows the placeholder
    await page.getByLabel("Your work email address").fill("pwned@free.test");
    await page.getByRole("button", { name: /Email me/ }).click();   // consent is required: the browser blocks it
    await expect(page.locator("main").getByRole("status")).toHaveCount(0);
    await page.getByLabel(/own work email/i).check();
    await page.getByRole("button", { name: /Email me/ }).click();
    await expect(page.locator("main").getByRole("status")).toContainText("confirmation link is on its way");

    await expect.poll(() => fs.existsSync(mailFile)).toBeTruthy();
    const mail = fs.readFileSync(mailFile, "utf8");
    expect(mail.split("\n")[0]).toBe("pwned@free.test");
    const link = mail.match(/https?:\/\/\S+#\S+/)![0];
    await page.goto(link);
    await page.getByRole("button", { name: "Run the check" }).click();
    await expect(page.getByRole("heading", { name: /Result: High/ })).toBeVisible();
    await expect(page.getByText("appears in 1 known breach.")).toBeVisible();
    expect(await page.content()).not.toContain("Adobe");              // names are never shown
    expect(page.url()).not.toContain("#");                            // token removed from the address bar

    await page.goto("/free-scan");
    await page.goto(link);                                            // the link works only once
    await page.getByRole("button", { name: "Run the check" }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("invalid or has expired");
  });

  test("a link without a token explains itself", async ({ page }) => {
    await page.goto("/free-scan/verify");
    await expect(page.locator("main").getByRole("alert")).toContainText("incomplete");
  });

  test("the public pages need no session but still carry the security headers", async ({ request }) => {
    const r = await request.get("/free-scan");
    expect(r.status()).toBe(200);
    expect(r.headers()["content-security-policy"]).toContain("script-src");
    expect(r.headers()["x-frame-options"]).toBe("DENY");
    const bad = await request.post("/api/free-scan", { data: { email: "a@b.com", consent: false } });
    expect(bad.status()).toBe(422);
    const bad2 = await request.post("/api/free-scan/verify", { data: { token: "x" } });
    expect(bad2.status()).toBe(404);
    // what a cross-site HTML form can send is refused outright
    for (const path of ["/api/free-scan", "/api/free-scan/verify"]) {
      const form = await request.post(path, { form: { email: "a@b.com", consent: "true", token: "x".repeat(30) } });
      expect(form.status()).toBe(415);
      const plain = await request.post(path, { data: '{"email":"a@b.com","consent":true}', headers: { "content-type": "text/plain" } });
      expect(plain.status()).toBe(415);
    }
  });
});
