import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });
const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };

async function plan(p: string) {
  const r = await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: p }) });
  expect(r.ok).toBeTruthy();
}
const box = (page: Page, kind: "security" | "cost") => page.locator("#schedule").locator("div.rounded", { has: page.getByRole("heading", { name: kind === "security" ? "Security checks" : "Cost checks", level: 3 }) });

test.describe("scan schedules (company admin)", () => {
  test.beforeAll(() => plan("pro"));
  test.afterAll(() => plan("free"));

  test("pick a time zone, create, pause and resume a schedule", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=schedule");
    const s = page.locator("#schedule");
    await expect(s.getByRole("heading", { name: "Scan schedule", level: 2 })).toBeVisible();
    await expect(s.getByText(/never changes anything/)).toBeVisible();
    await expect(s.getByText(/already running, the next one waits or is skipped/)).toBeVisible();

    await s.getByLabel("Your company’s time zone").selectOption("Asia/Kolkata");
    await s.getByRole("button", { name: "Save time zone" }).click();
    await expect(page.getByRole("status").first()).toContainText("Time zone saved");

    const sec = box(page, "security");
    await sec.getByLabel("How often").selectOption("daily");
    await sec.getByLabel("Time 1", { exact: true }).selectOption("15:00");
    await sec.getByLabel(/^Time 2/).selectOption("03:00");
    await sec.getByRole("button", { name: /Create schedule|Save changes/ }).click();
    await expect(page.getByRole("status").first()).toContainText("Schedule saved");
    await expect(sec).toContainText("Every day at 03:00, 15:00. About 61 scans a month.");
    await expect(sec).toContainText("Next run:");
    await expect(sec).toContainText("(Asia/Kolkata)");

    await sec.getByRole("button", { name: /^Pause/ }).click();
    await expect(page.getByRole("status").first()).toContainText("Schedule paused");
    await expect(box(page, "security")).toContainText("Paused");
    await box(page, "security").getByRole("button", { name: /^Resume/ }).click();
    await expect(page.getByRole("status").first()).toContainText("Schedule resumed");
    await expect(box(page, "security")).toContainText("Next run:");
  });

  test("a once-a-month cost schedule shows the cost note", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=schedule");
    const cost = box(page, "cost");
    await cost.getByLabel("How often").selectOption("monthly");
    await cost.getByLabel("Time 1", { exact: true }).selectOption("09:00");
    await cost.getByLabel("Which day", { exact: true }).selectOption("last");
    await cost.getByRole("button", { name: /Create schedule|Save changes/ }).click();
    await expect(page.getByRole("status").first()).toContainText("Schedule saved");
    await expect(box(page, "cost")).toContainText("On the last day of each month at 09:00. About 1 scan a month.");
    await expect(box(page, "cost")).toContainText("$0.01");
  });

  test("mistakes are explained and nothing changes", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=schedule");
    // the minimum gap between scans is checked by the backend and unit tests; the e2e server runs with the gap switched off
    await box(page, "security").getByLabel("How often").selectOption("weekly");
    await box(page, "security").getByRole("button", { name: /Save changes/ }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("at least one day");
    await expect(box(page, "security")).toContainText("Every day at 03:00, 15:00");           // unchanged

    await box(page, "security").getByLabel("How often").selectOption("daily");
    await box(page, "security").getByLabel("Time 1", { exact: true }).selectOption("");
    await box(page, "security").getByLabel(/^Time 2/).selectOption("");
    await box(page, "security").getByRole("button", { name: /Save changes/ }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("24-hour clock");
  });

  test("only the controls that fit the chosen frequency are shown", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=schedule");
    const sec = box(page, "security");
    await sec.getByLabel("How often").selectOption("interval");
    await expect(sec.getByLabel("Every", { exact: true })).toBeVisible();
    await expect(sec.getByLabel("Time 1", { exact: true })).toHaveCount(0);
    await sec.getByLabel("How often").selectOption("weekly");
    await expect(sec.getByRole("checkbox", { name: "Monday" })).toBeVisible();
    await expect(sec.getByLabel("Every", { exact: true })).toHaveCount(0);
    await sec.getByLabel("How often").selectOption("monthly");
    await expect(sec.getByLabel("Which day", { exact: true })).toBeVisible();
    await sec.getByLabel("Which day", { exact: true }).selectOption("date");
    await expect(sec.getByLabel("Day of the month")).toBeVisible();
  });

  test("the Schedule section passes the accessibility check", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=schedule");
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    expect(results.violations).toEqual([]);
  });

  test("an ordinary employee cannot open the page and the backend refuses them too", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/cloud");
    await expect(page.getByText(/available to company administrators/)).toBeVisible();
    await expect(page.locator("#schedule")).toHaveCount(0);
    const r = await fetch(`${API}/security/cloud/schedules`, { headers: { "X-API-Key": seed().acme.api_key, "X-User-Email": "emma@acme.test" } });
    expect(r.status).toBe(403);
  });

  test("another company's schedules are not visible", async ({ page }) => {
    const r = await fetch(`${API}/security/cloud/schedules`, { headers: { "X-API-Key": seed().globex.api_key, "X-User-Email": "admin@globex.test" } });
    expect([200, 403]).toContain(r.status);
    if (r.status === 200) expect((await r.json()).schedules).toEqual([]);
    expect(page).toBeTruthy();
  });
});
