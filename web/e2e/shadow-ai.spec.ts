import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });

const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };

test.describe("Shadow AI Guard (company admin)", () => {
  test.beforeAll(async () => {
    const r = await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "pro" }) });
    expect(r.ok).toBeTruthy();
  });
  test.afterAll(async () => {
    await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "free" }) });
  });

  test("starts off, needs the notice, then goes active", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/shadow-ai");
    await expect(page.getByRole("heading", { name: "Shadow AI Guard" })).toBeVisible();
    await expect(page.getByTestId("state")).toContainText("Off");
    await expect(page.getByText(/not a guarantee/i).first()).toBeVisible();
    await expect(page.getByTestId("notice-text")).toContainText("PLACEHOLDER");

    await page.getByLabel("Turn the Shadow AI Guard on").check();
    await page.getByRole("button", { name: "Save policy" }).click();
    await expect(page.getByText("Confirm that your employees have been given the notice before turning the guard on.")).toBeVisible();

    await page.getByLabel("I confirm our employees have been given this notice.").check();
    await page.getByLabel("Turn the Shadow AI Guard on").check();
    await page.getByLabel("Aadhaar number").selectOption("block");
    await page.getByLabel(/Company keywords/).fill("Project Falcon");
    await page.getByRole("button", { name: "Save policy" }).click();
    await expect(page.getByRole("status").first()).toContainText("Policy saved");
    await expect(page.getByTestId("state")).toContainText("Active");
    await expect(page.getByText(/Confirmed by admin@acme.test/)).toBeVisible();
    await expect(page.getByLabel("Aadhaar number")).toHaveValue("block");
  });

  test("a token is shown once and works for the extension API until revoked", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/shadow-ai");
    await page.getByLabel("Name for this token").fill("E2E laptops");
    await page.getByRole("button", { name: "Create enrolment token" }).click();
    const shown = await page.getByTestId("new-token").innerText();
    const token = /ext_[A-Za-z0-9_-]+/.exec(shown)?.[0];
    expect(token).toBeTruthy();

    const policy = await (await fetch(`${API}/extension/policy`, { headers: { "X-Extension-Token": token! } })).json();
    expect(policy.enabled).toBe(true);
    expect(policy.rules.aadhaar).toBe("block");
    expect(policy.keywords).toEqual(["Project Falcon"]);
    const ev = await fetch(`${API}/extension/events`, { method: "POST", headers: { "X-Extension-Token": token!, "Content-Type": "application/json" },
      body: JSON.stringify({ user_email: "emma@acme.test", events: [{ site: "chatgpt", rule: "aadhaar", action: "blocked", count: 2 }, { site: "chatgpt", rule: "site_use", action: "seen" }] }) });
    expect(ev.ok).toBeTruthy();

    await page.reload();                                                    // the secret is gone after reload
    await expect(page.getByTestId("new-token")).toHaveCount(0);
    await expect(page.getByText(token!)).toHaveCount(0);
    await expect(page.getByRole("row", { name: /E2E laptops/ })).toBeVisible();
    await expect(page.getByRole("table", { name: "AI sites in use" })).toContainText("ChatGPT");
    await expect(page.getByRole("table", { name: "What was detected" })).toContainText("Aadhaar number");
    await expect(page.getByText("emma@acme.test")).toHaveCount(0);          // totals only, no names

    await page.getByRole("button", { name: "Revoke token E2E laptops" }).click();
    await expect(page.getByRole("status").first()).toContainText("Token revoked");
    expect((await fetch(`${API}/extension/policy`, { headers: { "X-Extension-Token": token! } })).status).toBe(401);
  });

  test("the page passes the accessibility check", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/shadow-ai");
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    expect(results.violations).toEqual([]);
  });

  test("an ordinary employee cannot open it", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/shadow-ai");
    await expect(page.getByText(/available to company administrators/)).toBeVisible();
    await expect(page.getByRole("link", { name: "Shadow AI" })).toHaveCount(0);
  });
});
