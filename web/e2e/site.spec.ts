import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { finishIdpLogin, signIn } from "./helpers";

async function scan(page: Page, label: string) {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"]).analyze();
  expect(r.violations.map((v) => `${label}: ${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`)).toEqual([]);
}

/** Collects anything the browser refuses because of the Content-Security-Policy. */
function watchCsp(page: Page): string[] {
  const bad: string[] = [];
  page.on("console", (m) => { if (/content security policy|refused to/i.test(m.text())) bad.push(m.text()); });
  page.on("pageerror", (e) => bad.push(String(e)));
  return bad;
}

test.describe("company website", () => {
  test("the home page introduces the company and both products, and passes accessibility checks", async ({ page }) => {
    const csp = watchCsp(page);
    await page.goto("/");
    await expect(page).toHaveTitle("Esy Shapes: IT help and security checks for growing companies");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("IT help and security checks");
    await expect(page.getByRole("heading", { name: "Who we are" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "What we do" })).toBeVisible();
    const products = page.getByRole("region", { name: "Two products, kept separate" });
    await expect(products.getByRole("heading", { name: "EsyIT Manage" })).toBeVisible();
    await expect(products.getByRole("heading", { name: "EsySecure Watch" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Services" })).toBeVisible();
    await scan(page, "home");
    expect(csp).toEqual([]);
  });

  test("it can be indexed by search engines, unlike the dashboard", async ({ page, request }) => {
    await page.goto("/");
    expect(await page.locator('meta[name="robots"]').count()).toBe(0);
    await page.goto("/login");
    expect(await page.locator('meta[name="robots"]').getAttribute("content")).toContain("noindex");
    expect((await request.get("/robots.txt")).status()).toBe(200);
  });

  test("two separate logins: the menu, the chooser and each product's own sign-in", async ({ page }) => {
    await page.goto("/");
    await page.locator("summary", { hasText: "Log in" }).click();
    const menu = page.locator("details");
    await expect(menu.getByRole("link", { name: "Log in to EsyIT Manage" })).toBeVisible();
    await expect(menu.getByRole("link", { name: "Log in to EsySecure Watch" })).toBeVisible();

    await page.goto("/login");
    await expect(page.getByRole("heading", { name: "Log in" })).toBeVisible();
    await scan(page, "login chooser");
    await page.getByRole("link", { name: "Log in to EsySecure Watch" }).click();
    await expect(page).toHaveURL("/login/esysecure-watch");
    await expect(page.getByRole("heading", { name: "EsySecure Watch" })).toBeVisible();
    await expect(page.getByText(/for company administrators/)).toBeVisible();
    await scan(page, "secure login");
    await page.goto("/login/esyit-manage");
    await expect(page.getByRole("heading", { name: "EsyIT Manage" })).toBeVisible();
    await scan(page, "esyit login");
    expect((await page.goto("/login/not-a-product"))?.status()).toBe(404);
  });

  test("each login lands in its own product", async ({ page }) => {
    await page.goto("/login/esysecure-watch");
    await page.getByRole("link", { name: "Sign in" }).click();
    await finishIdpLogin(page, "admin@acme.test");
    await expect(page).toHaveURL("/overview");
  });

  test("a signed-in person sees dashboard links instead of the login menu", async ({ page }) => {
    await signIn(page, "admin@acme.test");
    await page.goto("/");
    await expect(page.getByRole("link", { name: "Open EsyIT Manage" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Open EsySecure Watch" })).toBeVisible();
    await expect(page.locator("summary", { hasText: "Log in" })).toHaveCount(0);
  });
});
