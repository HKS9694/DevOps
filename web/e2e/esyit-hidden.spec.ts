import { expect, test } from "@playwright/test";
import { signIn } from "./helpers";

/** Only meaningful when the stack is started with ESYIT_MANAGE_ENABLED=false:
 *    ESYIT_MANAGE_ENABLED=false PW_CHROMIUM_PATH=... npx playwright test e2e/esyit-hidden.spec.ts --project=desktop
 *  (the other specs expect EsyIT Manage to be on). */
test.skip(process.env.ESYIT_MANAGE_ENABLED !== "false", "run with ESYIT_MANAGE_ENABLED=false");

test.describe("EsyIT Manage switched off", () => {
  test("the website offers only EsySecure Watch to log in to, and the product page says coming later", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("link", { name: /^Log in to EsyIT Manage/ })).toHaveCount(0);
    await page.locator("summary", { hasText: "Log in" }).first().click();
    await expect(page.getByRole("link", { name: "Log in to EsySecure Watch" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Log in to EsyIT Manage" })).toHaveCount(0);
    await page.goto("/products/esyit-manage");
    await expect(page.getByRole("heading", { name: "Coming later" })).toBeVisible();
    await expect(page.getByRole("link", { name: /Log in/ })).toHaveCount(0);
    expect((await page.goto("/products/esyit-manage/how-to-use"))?.status()).toBe(404);
    const sitemap = await (await page.request.get("/sitemap.xml")).text();
    expect(sitemap).not.toContain("esyit-manage");
  });

  test("login goes straight to EsySecure Watch and the EsyIT login does not exist", async ({ page }) => {
    await page.goto("/login");
    await expect(page.getByRole("heading", { name: "EsySecure Watch" })).toBeVisible();
    await expect(page.getByText("Looking for EsyIT Manage")).toHaveCount(0);
    expect((await page.goto("/login/esyit-manage"))?.status()).toBe(404);
  });

  test("the dashboard has no tickets, approvals or quality report, and Settings is in the Secure Watch menu", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/overview");
    const nav = page.getByRole("navigation", { name: "Main" });
    await expect(nav.getByRole("link", { name: "Overview" })).toBeVisible();
    for (const n of ["Tickets", "Quality report"]) await expect(nav.getByRole("link", { name: n })).toHaveCount(0);
    await expect(page.getByRole("link", { name: /Open EsyIT Manage/ })).toHaveCount(0);
    await nav.getByRole("link", { name: "Approvals" }).click();                                   // EsySecure Watch has its own approvals page
    await expect(page.getByRole("heading", { name: "Approvals", level: 1 })).toBeVisible();
    await nav.getByRole("link", { name: "Settings" }).click();
    await expect(page).toHaveURL(/\/settings/);
    await expect(page.getByText("EsySecure Watch").first()).toBeVisible();
    for (const p of ["/tickets", "/qa"]) {
      await page.goto(p);
      await expect(page).toHaveURL(/\/overview$/);
    }
  });
});
