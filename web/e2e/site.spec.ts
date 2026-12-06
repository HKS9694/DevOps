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
    await expect(page).toHaveTitle("EsyShapes: IT help and security checks");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("IT help for your staff");
    await expect(page.getByRole("heading", { name: /EsyShapes makes IT help and security software for companies of any size/ })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Products, help and projects" })).toBeVisible();
    const products = page.getByRole("region", { name: "Two products, kept separate" });
    await expect(products.getByRole("heading", { name: "EsyIT Manage" })).toBeVisible();
    await expect(products.getByRole("heading", { name: "EsySecure Watch" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "How our products behave" })).toBeVisible();
    await expect(page.getByRole("term").filter({ hasText: "No passwords in chat" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "If you want a hand" })).toBeVisible();
    await expect(page.getByRole("img", { name: "EsyShapes" }).first()).toBeVisible();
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

  test("the EsyIT Manage pages describe the product and how to use it", async ({ page }) => {
    const csp = watchCsp(page);
    await page.goto("/products/esyit-manage");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("EsyIT Manage");
    await expect(page.getByRole("heading", { name: "What it does not do" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Planned, not available yet" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Log in to EsyIT Manage" })).toHaveAttribute("href", "/login/esyit-manage");
    await expect(page.getByRole("link", { name: "Request a demo" })).toHaveAttribute("href", /kind=demo&product=esyit_manage/);
    await scan(page, "esyit product");
    await page.getByRole("link", { name: /How to use EsyIT Manage/ }).click();
    await expect(page).toHaveURL("/products/esyit-manage/how-to-use");
    await expect(page.getByRole("heading", { name: "Step by step" })).toBeVisible();
    await expect(page.getByRole("listitem").filter({ hasText: "Managers approve from their phone" })).toBeVisible();
    await scan(page, "esyit how-to");
    expect(csp).toEqual([]);
  });

  test("the EsySecure Watch pages list the seven modules and a guide for each", async ({ page }) => {
    const csp = watchCsp(page);
    await page.goto("/products/esysecure-watch");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("EsySecure Watch");
    const modules = page.getByRole("region", { name: "What each one looks at" }).getByRole("listitem");
    await expect(modules).toHaveCount(7);
    await expect(page.getByRole("link", { name: "Log in to EsySecure Watch" })).toHaveAttribute("href", "/login/esysecure-watch");
    await expect(page.getByText(/not a guarantee, an audit or a certification/).first()).toBeVisible();
    await scan(page, "secure product");
    await page.goto("/products/esysecure-watch/how-to-use");
    for (const name of ["Leaked Password Alert", "Cloud Watchdog", "Readiness checklist", "Shadow AI Guard", "API Key Watch", "Backup Restore Verifier", "AI Agent Firewall"]) {
      await expect(page.getByRole("heading", { name, level: 2 })).toBeVisible();
    }
    await scan(page, "secure how-to");
    expect(csp).toEqual([]);
  });

  test("services, privacy and terms pages", async ({ page }) => {
    await page.goto("/services");
    await expect(page.getByRole("region", { name: "Support" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Projects" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Ask about support" })).toHaveAttribute("href", "/contact?kind=support");
    await scan(page, "services");
    for (const [path, h] of [["/privacy", "Privacy"], ["/terms", "Terms"]]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1, name: h })).toBeVisible();
      await expect(page.getByText("Placeholder, pending legal review")).toBeVisible();
      await scan(page, path);
    }
  });

  test("the contact form is pre-filled from the link, sends the enquiry and the team can see it", async ({ page }) => {
    const csp = watchCsp(page);
    await page.goto("/contact?kind=support&product=esysecure_watch");
    await expect(page.getByLabel("What is this about?")).toHaveValue("support");
    await expect(page.getByLabel("Which product?")).toHaveValue("esysecure_watch");
    await expect(page.getByText(/PLACEHOLDER - pending legal review/)).toBeVisible();
    await scan(page, "contact");
    // letters only: a run of digits can look like a card number and is then masked by the secret filter, which made this test fail about 1 run in 10
    const marker = `marker${[...String(Date.now())].map((d) => "abcdefghij"[Number(d)]).join("")}`;
    await page.getByLabel("Your name", { exact: true }).fill("Asha Rao");
    await page.getByLabel("Your email address").fill("asha@example.com");
    await page.getByLabel("Company (optional)").fill("Rao Traders");
    await page.getByLabel("How can we help?").fill(`Please help us connect our AWS account. ${marker}`);
    await page.getByRole("checkbox").check();
    await page.getByRole("button", { name: "Send message" }).click();
    await expect(page.getByRole("status")).toContainText("We have your message");
    const list = await (await fetch("http://127.0.0.1:8100/admin/enquiries", { headers: { "X-Admin-Token": "e2e-admin-token" } })).json() as { items: { message: string; kind: string; product: string; email: string }[] };
    const mine = list.items.find((e) => e.message.includes(marker));
    expect(mine).toMatchObject({ kind: "support", product: "esysecure_watch", email: "asha@example.com" });
    expect(csp).toEqual([]);
  });

  test("the contact form checks its fields and ignores unknown pre-fill values", async ({ page }) => {
    await page.goto("/contact?kind=<script>&product=evil");
    await expect(page.getByLabel("What is this about?")).toHaveValue("demo");
    await expect(page.getByLabel("Which product?")).toHaveValue("");
    await page.getByLabel("Your name", { exact: true }).fill("A");
    await page.getByLabel("Your email address").fill("not-an-email");
    await page.getByLabel("How can we help?").fill("short");
    await page.getByRole("button", { name: "Send message" }).click();
    await expect(page.getByRole("status")).toHaveCount(0);                                 // the browser stopped it
    expect(await page.getByLabel("Your email address").evaluate((el: HTMLInputElement) => el.validity.valid)).toBe(false);
  });

  test("the enquiry route accepts only JSON from our own pages", async ({ request }) => {
    const r = await request.post("/api/enquiry", { form: { kind: "demo" } });
    expect(r.status()).toBe(415);
    const bad = await request.post("/api/enquiry", { data: { kind: "demo" } });
    expect(bad.status()).toBe(422);
  });

  test("after login each product shows only its own menu, with a link to the other", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/tickets");
    const main = page.getByRole("navigation", { name: "Main" });
    await expect(page.getByText("EsyIT Manage", { exact: true }).first()).toBeVisible();
    for (const n of ["Tickets", "Approvals", "Quality report", "Settings"]) await expect(main.getByRole("link", { name: n })).toBeVisible();
    for (const n of ["Overview", "Cloud", "Backups", "AI agents"]) await expect(main.getByRole("link", { name: n })).toHaveCount(0);
    await page.getByRole("link", { name: "Open EsySecure Watch" }).click();
    await expect(page).toHaveURL("/overview");
    for (const n of ["Overview", "Leaked passwords", "Cloud", "Readiness", "Shadow AI", "API keys", "Backups", "AI agents"]) await expect(main.getByRole("link", { name: n })).toBeVisible();
    for (const n of ["Tickets", "Approvals", "Settings"]) await expect(main.getByRole("link", { name: n })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Open EsyIT Manage" })).toBeVisible();
    await expect(page.getByRole("link", { name: "EsyShapes website" })).toHaveAttribute("href", "/");
    await page.getByRole("link", { name: "Open EsyIT Manage" }).click();
    await expect(page).toHaveURL("/tickets");
  });

  test("an employee sees no link to the security product", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/tickets");
    await expect(page.getByRole("link", { name: "Open EsySecure Watch" })).toHaveCount(0);
    await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Tickets" })).toBeVisible();
  });
});

test.describe("dashboard sidebar (desktop)", () => {
  test("the menu is on the left, the page is on the right, and the account controls are in the sidebar", async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await signIn(page, "admin@acme.test", "/cloud");
    const nav = page.getByRole("navigation", { name: "Main" });
    const main = page.locator("main");
    const n = (await nav.boundingBox())!, m = (await main.boundingBox())!;
    expect(n.x + n.width).toBeLessThanOrEqual(m.x + 1);                 // the menu ends before the page starts
    expect(m.width).toBeGreaterThan(800);
    expect(n.height).toBeGreaterThan(150);                              // a vertical list, not one row
    await expect(nav.getByRole("link", { name: "Cloud" })).toHaveAttribute("aria-current", "page");
    const out = (await page.getByRole("button", { name: "Sign out" }).boundingBox())!;
    expect(out.x + out.width).toBeLessThanOrEqual(m.x + 1);             // Sign out lives in the sidebar
    expect(out.y + out.height).toBeLessThanOrEqual(720);                // and is visible without scrolling
    await expect(page.getByRole("link", { name: "Open EsyIT Manage" })).toBeVisible();
    const noScroll = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(noScroll).toBeLessThanOrEqual(0);
  });
});
