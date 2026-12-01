import { expect, test, type Page } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });

const TITLE = "sam@overview-e2e.com appears in the Adobe data breach";
const card = (page: Page) => page.locator('li[id^="f-"]').filter({ has: page.getByText(TITLE) });

/** Makes sure the shared findings layer holds one exposure for Sam: add and verify the domain, then run the scan. */
async function prepare() {
  const h = { "X-API-Key": seed().acme.api_key, "X-User-Email": "admin@acme.test", "Content-Type": "application/json" };
  // an earlier spec may have switched on automatic reset requests; this spec tests the manual button on its own
  const settings = await fetch(`${API}/security/settings`, { method: "PUT", headers: h, body: JSON.stringify({ notify_users: false, auto_reset: false, revoke_sessions: false }) });
  expect(settings.ok).toBeTruthy();
  const add = await fetch(`${API}/security/domains`, { method: "POST", headers: h, body: JSON.stringify({ domain: "overview-e2e.com" }) });
  if (add.status === 201) {
    const d = (await add.json()) as { id: number };
    const v = await fetch(`${API}/security/domains/${d.id}/verify`, { method: "POST", headers: h });
    expect(v.ok).toBeTruthy();
  } else {
    expect(add.status).toBe(409); // already added by an earlier run
  }
  const run = await fetch(`${API}/admin/leaks/run`, { method: "POST", headers: { "X-Admin-Token": "e2e-admin-token" } });
  expect(run.ok).toBeTruthy();
}

test.describe("security overview (company admin)", () => {
  test.beforeAll(async () => { await prepare(); });

  test("score, modules, findings and scans on one page", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/overview");
    await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Overview" })).toBeVisible();
    await expect(page.getByText(/modules on: .*Leaked passwords/)).toBeVisible();
    await expect(page.getByText(/not a guarantee or a certification/i).first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "Advisory risk score" })).toBeVisible();
    await expect(page.locator("meter").first()).toBeVisible();
    await page.getByText("How the score is worked out").click();
    await expect(page.getByText(/critical 25, high 12, medium 4, low 1/)).toBeVisible();
    await expect(page.getByRole("table", { name: /Open findings and score points per module/ })).toContainText("Leaked passwords");
    const c = card(page);
    await expect(c).toContainText("High");
    await expect(c).toContainText("Why it matters");
    await expect(c).toContainText("How to fix");
    await expect(page.getByRole("table", { name: "Most recent scans" })).toContainText("Leaked passwords");
  });

  test("statuses can be changed and filters narrow the list", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/overview");
    await card(page).getByLabel(/Mark as/).selectOption("acknowledged");
    await card(page).getByRole("button", { name: /^Save/ }).click();
    await expect(page.getByText("Status saved.")).toBeVisible();
    await expect(card(page)).toContainText("Acknowledged");
    await card(page).getByLabel(/Mark as/).selectOption("fixed");
    await card(page).getByRole("button", { name: /^Save/ }).click();
    await expect(page.getByText("Status saved.")).toBeVisible();
    await expect(card(page)).toHaveCount(0);                                             // fixed findings leave the default list
    await page.getByLabel("Status").selectOption("fixed");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(card(page)).toContainText("Fixed");
    await card(page).getByLabel(/Mark as/).selectOption("open");
    await card(page).getByRole("button", { name: /^Save/ }).click();
    await expect(page.getByText("Status saved.")).toBeVisible();
    await page.goto("/overview?severity=critical&module=cloud");
    await expect(page.getByText("No findings match those filters.")).toBeVisible();
    await page.goto("/overview?severity=../admin&module=evil&status=nope&page=-3");        // hand-edited URLs fall back safely
    await expect(card(page)).toBeVisible();
  });

  test("the fix button only asks for approval, and only once", async ({ page, browser }) => {
    await signIn(page, "admin@acme.test", "/overview");
    await card(page).getByRole("button", { name: /Ask for a password reset/ }).click();
    await expect(page.getByText(/Approval requested/)).toBeVisible();
    await card(page).getByRole("button", { name: /Ask for a password reset/ }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("already waiting for approval");
    // the manager sees a leak-alert approval request; reject it so other tests are unaffected
    const boss = await (await browser.newContext()).newPage();
    await signIn(boss, "boss@acme.test", "/approvals");
    const req = boss.getByRole("listitem").filter({ hasText: "Sam Seen" });
    await expect(req).toContainText("leaked-password alert");
    await req.getByRole("button", { name: /Reject/ }).click();
    await expect(boss.getByText(/Rejected/)).toBeVisible();
  });

  test("employees and companies without a module do not get the page", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/overview");
    await expect(page.locator("main").getByRole("status")).toContainText("company administrators");
    await expect(page.getByRole("link", { name: "Overview" })).toHaveCount(0);
    await page.context().clearCookies();
    await signIn(page, "admin@globex.test", "/overview");
    await expect(page.locator("main").getByRole("status")).toContainText("No security module is included");
  });
});
