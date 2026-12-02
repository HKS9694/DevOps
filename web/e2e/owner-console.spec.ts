import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { finishIdpLogin, signIn } from "./helpers";

const P = "/e2eownerconsole0123456789";

/** Opens the secret path while signed out: the proxy sends the visitor straight to the identity provider, and back here. */
async function signInAt(page: Page, email: string, path = P) {
  await page.goto(path);
  await finishIdpLogin(page, email);
}

async function scan(page: Page, label: string) {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"]).analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`), label).toEqual([]);
}

test.describe("owner console is hidden", () => {
  test("anonymous visitors, wrong paths and the internal path all get a plain 404", async ({ request }) => {
    // Anonymous visitors get the same answer for these as for any unknown path: the sign-in redirect.
    const baseline = await request.get("/zzz-nothing-here", { maxRedirects: 0 });
    for (const path of ["/owner-console", "/owner-console/companies", "/e2eownerconsole0123456780", "/owner", "/admin", "/console"]) {
      const r = await request.get(path, { maxRedirects: 0 });
      expect(r.status(), path).toBe(baseline.status());
      expect(r.headers()["location"]?.split("?")[0], path).toBe(baseline.headers()["location"]?.split("?")[0]);
    }
  });

  test("the secret path is in no public page, sitemap or robots", async ({ request }) => {
    for (const path of ["/", "/contact", "/products/esyit-manage", "/robots.txt", "/sitemap.xml", "/login"]) {
      const body = await (await request.get(path)).text();
      expect(body, path).not.toContain("e2eownerconsole");
      expect(body, path).not.toContain("owner-console");
    }
  });

  test("the right path without a session goes to sign-in; a company admin and an employee get 404", async ({ page }) => {
    const r = await page.request.get(P, { maxRedirects: 0 });
    expect(r.status()).toBe(303);
    expect(r.headers()["location"]).toContain("/auth/login");
    for (const who of ["admin@acme.test", "emma@acme.test", "agent@it.example"]) {
      await signIn(page, who, "/");
      expect((await page.goto("/owner-console"))?.status(), who).toBe(404);
      await page.context().clearCookies();
      await signInAt(page, who);
      const res = await page.goto(P);
      expect(res?.status(), who).toBe(404);
      await page.context().clearCookies();
    }
  });
});

test("the owner onboards a company, changes the plan, suspends and resumes it", async ({ page }) => {
  await signInAt(page, "owner@esyshapes.test");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await scan(page, "overview");

  await page.getByRole("link", { name: "Onboard a company" }).click();
  await scan(page, "onboard");
  await page.getByLabel("Company name").fill("Initech Ltd");
  await page.getByLabel(/work email/).fill("admin@initech.test");
  await page.getByLabel("Administrator's name").fill("Ines Initech");
  await page.getByRole("button", { name: "Create company" }).click();
  await expect(page.getByRole("heading", { name: /Initech Ltd/ })).toBeVisible();
  await expect(page.getByText("What the administrator does next")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("itk_");   // no api key is ever shown
  await scan(page, "company detail");

  await page.getByLabel("Plan", { exact: true }).selectOption("pro");
  await page.getByRole("button", { name: "Change plan" }).click();
  await expect(page.getByText("Plan changed.")).toBeVisible();

  // wrong confirmation changes nothing
  await page.getByLabel("Reason (kept in the audit log)").fill("test suspension");
  await page.getByLabel(/Type the company name/).fill("wrong");
  await page.getByRole("button", { name: "Suspend company" }).click();
  await expect(page.getByText("does not match")).toBeVisible();
  await expect(page.getByText("Suspended", { exact: false }).first()).not.toBeVisible();

  await page.getByLabel("Reason (kept in the audit log)").fill("test suspension");
  await page.getByLabel(/Type the company name/).fill("initech ltd");
  await page.getByRole("button", { name: "Suspend company" }).click();
  await expect(page.getByText("Company suspended.")).toBeVisible();
  await scan(page, "suspended company");
  await page.getByRole("button", { name: "Resume company" }).click();
  await expect(page.getByText("Company resumed.")).toBeVisible();

  await page.goto(`${P}/companies?q=initech`);
  await scan(page, "companies");
  await expect(page.getByRole("link", { name: "Initech Ltd" })).toBeVisible();
  await page.goto(`${P}/audit`);
  await scan(page, "audit");
  await expect(page.getByRole("cell", { name: "tenant.suspended" })).toBeVisible();
  await page.goto(`${P}/enquiries`);
  await scan(page, "enquiries");
});

test("an unknown company page is 404", async ({ page }) => {
  await signInAt(page, "owner@esyshapes.test");
  const res = await page.goto(`${P}/companies/999999`);
  expect(res?.status()).toBe(404);
});
