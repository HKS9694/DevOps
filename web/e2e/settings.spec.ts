import { expect, test } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe("settings", () => {
  test("admins see what is connected, never credentials", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/settings");
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
    await expect(page.getByText("Acme Ltd").first()).toBeVisible();
    await expect(page.getByText("Not connected").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Rotate API key" })).toBeVisible();
    expect(await page.content()).not.toContain(seed().acme.api_key);
  });

  test("employees are told it is not available", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/settings");
    await expect(page.locator("main").getByRole("status")).toContainText("company administrators");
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
