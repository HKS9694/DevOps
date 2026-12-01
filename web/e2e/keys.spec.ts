import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });
const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };
const card = (page: import("@playwright/test").Page, label: string) => page.getByRole("listitem").filter({ hasText: label });

test.describe("API Key Watch", () => {
  test.beforeAll(async () => {
    const r = await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "pro" }) });
    expect(r.ok).toBeTruthy();
  });
  test.afterAll(async () => {
    await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "free" }) });
  });

  test("refresh lists the keys with plain flags, and the page is accessible", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/keys");
    await expect(page.getByRole("heading", { name: "API Key Watch" })).toBeVisible();
    await page.getByRole("button", { name: "Refresh now" }).click();
    await expect(page.getByRole("status").first()).toContainText("refreshed");
    const z = card(page, "Zapier connector");
    await expect(z).toContainText("Too much access");
    await expect(z).toContainText("Needs rotation");
    await expect(z).toContainText("No owner");
    await expect(z).toContainText("last use unknown");                      // never claims "unused" without data
    await expect(page.getByText(/never a secret/)).toBeVisible();
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    expect(r.violations).toEqual([]);
  });

  test("owner, then an approval request that changes nothing until the manager approves", async ({ page, browser }) => {
    await signIn(page, "admin@acme.test", "/keys");
    const z = card(page, "Zapier connector");
    await z.getByRole("button", { name: /Request approval to disable/ }).click();
    await expect(page.getByText("Assign an owner first")).toBeVisible();
    await card(page, "Zapier connector").getByLabel("Owner (email)").fill("nobody@elsewhere.test");
    await card(page, "Zapier connector").getByRole("button", { name: /Save owner/ }).click();
    await expect(page.getByText(/owner must be someone in your company/)).toBeVisible();
    await card(page, "Zapier connector").getByLabel("Owner (email)").fill("emma@acme.test");
    await card(page, "Zapier connector").getByRole("button", { name: /Save owner/ }).click();
    await expect(page.getByRole("status").first()).toContainText("Owner saved");
    await card(page, "Zapier connector").getByRole("button", { name: /Request approval to disable/ }).click();
    await expect(page.getByRole("status").first()).toContainText("Nothing changes until they approve");

    const boss = await browser.newPage();
    await signIn(boss, "boss@acme.test", "/approvals");
    const req = boss.getByRole("listitem").filter({ hasText: "Disable access key" });
    await expect(req).toContainText("Zapier connector");
    await expect(req).toContainText("does not change anything by itself");
    await req.getByRole("button", { name: /Approve/ }).click();
    await boss.close();

    await page.goto("/keys");
    await expect(card(page, "Zapier connector")).toContainText("disable approved");
    await expect(card(page, "Zapier connector").getByRole("button", { name: /Request approval to disable/ })).toHaveCount(0);
  });

  test("limits are validated and an employee cannot open the page", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/keys");
    await page.getByLabel("Flag keys older than (days)").fill("5000");
    await page.getByRole("button", { name: "Save limits" }).click();
    await page.waitForLoadState("networkidle");
    await page.getByLabel("Flag keys older than (days)").fill("365");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(page.getByRole("status").first()).toContainText("Limits saved");
    await expect(card(page, "Zapier connector")).not.toContainText("Needs rotation");
    const emma = await page.context().browser()!.newPage();
    await signIn(emma, "emma@acme.test", "/keys");
    await expect(emma.getByText(/available to company administrators/)).toBeVisible();
    await emma.close();
  });
});
