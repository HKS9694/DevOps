import { expect, test } from "@playwright/test";
import { API, runQaJob, seed, signIn } from "./helpers";

test.describe("quality report", () => {
  test("admins see the advisory monthly report after scoring", async ({ page }) => {
    await runQaJob();
    await signIn(page, "admin@acme.test", "/qa");
    await expect(page.getByRole("heading", { name: "Quality report" })).toBeVisible();
    await expect(page.getByText(/advisory/i).first()).toBeVisible();
    const scored = page.locator("dt", { hasText: "Tickets scored" }).locator("xpath=following-sibling::dd");
    await expect(scored).not.toHaveText("0");
    await expect(page.getByRole("table", { name: /correctness/i })).toBeVisible();
    await expect(page.locator("meter").first()).toBeVisible();
    await page.getByLabel("Month").fill("2020-01");
    await page.getByRole("button", { name: "Show" }).click();
    await expect(page).toHaveURL(/month=2020-01/);
    await expect(page.getByText("No scored tickets this month.").first()).toBeVisible();
  });

  test("a hand-edited month falls back to the current month instead of failing", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/qa?month=2026-13");
    await expect(page.getByRole("heading", { name: "Quality report" })).toBeVisible();
  });

  test("employees cannot see it; IT staff can", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/qa");
    await expect(page.locator("main").getByRole("status")).toContainText("available to company administrators and IT staff");
    await expect(page.getByRole("link", { name: "Quality report" })).toHaveCount(0);
    await page.context().clearCookies();
    await signIn(page, "agent@it.example", "/qa");
    await expect(page.getByRole("heading", { name: "Quality report" })).toBeVisible();
  });
});

test.describe("settings", () => {
  test("admins see what is connected, never credentials", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/settings");
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
    await expect(page.getByText("Acme Ltd").first()).toBeVisible();
    await expect(page.getByText("Not connected").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Rotate API key" })).toBeVisible();
    expect(await page.content()).not.toContain(seed().acme.api_key);
  });

  test("employees are told it is not available; staff may look but not rotate", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/settings");
    await expect(page.locator("main").getByRole("status")).toContainText("company administrators and IT staff");
    await page.context().clearCookies();
    await signIn(page, "agent@it.example", "/settings");
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Rotate API key" })).toHaveCount(0);
    await expect(page.getByText("Only company administrators can rotate the API key.")).toBeVisible();
  });

  test("rotating the key shows the new one once; the old one stops working", async ({ page }) => {
    const old = seed().rotato.api_key;
    const me = (key: string) => fetch(`${API}/me`, { headers: { "X-API-Key": key, "X-User-Email": "admin@rotato.test" } });
    expect((await me(old)).status).toBe(200);
    await signIn(page, "admin@rotato.test", "/settings");
    await page.getByRole("button", { name: "Rotate API key" }).click();     // unticked box: blocked
    await expect(page.getByTestId("new-key")).toHaveCount(0);
    await page.getByLabel(/current key stops working/).check();
    await page.getByRole("button", { name: "Rotate API key" }).click();
    const shown = page.getByTestId("new-key");
    await expect(shown).toBeVisible();
    const fresh = (await shown.textContent())!.trim();
    expect(fresh).toMatch(/^itk_/);
    expect(fresh).not.toBe(old);
    expect((await me(old)).status).toBe(401);                                 // old key is dead
    expect((await me(fresh)).status).toBe(200);                               // new key works
    // not kept anywhere in the browser: URL, storage, cookies; gone after a reload
    expect(page.url()).not.toContain(fresh);
    expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).not.toContain(fresh);
    expect(JSON.stringify(await page.context().cookies())).not.toContain(fresh);
    await page.reload();
    await expect(page.getByTestId("new-key")).toHaveCount(0);
    expect(await page.content()).not.toContain(fresh);
  });
});
