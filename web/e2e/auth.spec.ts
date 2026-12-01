import { expect, test } from "@playwright/test";
import { signIn } from "./helpers";

test("the company website is public; a deep link sends you to that product's sign-in and then back", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("IT help and security checks");
  await page.goto("/tickets");
  await expect(page).toHaveURL(/\/login\?returnTo=%2Ftickets/);
  await expect(page.getByRole("heading", { name: "EsyIT Manage" })).toBeVisible();
  await signIn(page, "emma@acme.test", "/tickets");
  await expect(page).toHaveURL("/tickets");
  await expect(page.getByRole("heading", { name: "My tickets" })).toBeVisible();
  await expect(page.getByText("Acme Ltd").first()).toBeVisible();
  await expect(page.getByText("Emma Employee").first()).toBeVisible();
});

test("signing in from the default address lands on the product's own home", async ({ page }) => {
  await signIn(page, "emma@acme.test");
  await expect(page).toHaveURL("/tickets");
});

test("the session cookie is httpOnly, SameSite=Lax, encrypted and invisible to page scripts", async ({ page, context }) => {
  await signIn(page, "emma@acme.test");
  const cookies = await context.cookies();
  const session = cookies.find((c) => c.name === "it_session");
  expect(session).toBeDefined();
  expect(session!.httpOnly).toBe(true);
  expect(session!.sameSite).toBe("Lax");
  const [header, , , ciphertext] = session!.value.split(".");
  expect(session!.value.split(".")).toHaveLength(5);           // a JWE, not a readable JWT
  expect(JSON.parse(Buffer.from(header, "base64url").toString())).toEqual({ alg: "dir", enc: "A256GCM" });
  expect(Buffer.from(ciphertext, "base64url").toString("latin1")).not.toContain("eyJ"); // no plain token inside
  expect(await page.evaluate(() => document.cookie)).not.toContain("it_session");
  expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).toBe("{}");
  // the one-time login transaction cookie is gone after the callback
  expect(cookies.find((c) => c.name === "it_oidc_tx")?.value ?? "").toBe("");
});

test("pages carry a nonce-based CSP and hardening headers; the framework is not advertised", async ({ request }) => {
  const r = await request.get("/login");
  const csp = r.headers()["content-security-policy"];
  expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/);
  expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
  expect(csp).toContain("frame-ancestors 'none'");
  expect(r.headers()["x-frame-options"]).toBe("DENY");
  expect(r.headers()["x-content-type-options"]).toBe("nosniff");
  expect(r.headers()["cache-control"]).toBe("no-store");
  expect(r.headers()["x-powered-by"]).toBeUndefined();
  const nonce = /'nonce-([^']+)'/.exec(csp)![1];
  const html = await r.text();
  for (const tag of html.match(/<script\b[^>]*>/g) ?? []) expect(tag).toContain(`nonce="${nonce}"`);
});

for (const evil of ["https://evil.example/", "//evil.example", "/\\evil.example", "/auth/login", "javascript:alert(1)"]) {
  test(`a crafted returnTo cannot send users off-site: ${evil}`, async ({ page }) => {
    await page.goto(`/login?returnTo=${encodeURIComponent(evil)}`);
    await page.getByRole("link", { name: "Sign in" }).click();
    await page.locator('input[name="login"]').fill("emma@acme.test");
    await page.locator('input[name="password"]').fill("x");
    await page.getByRole("button", { name: /sign-?in/i }).click();
    await page.getByRole("button", { name: "Continue" }).click({ timeout: 5_000 }).catch(() => undefined);
    await page.waitForURL((u) => u.origin === "http://localhost:3100");
    expect(new URL(page.url()).origin).toBe("http://localhost:3100");   // never off-site
    expect(new URL(page.url()).pathname).toBe("/tickets");              // the safe default ("/")
  });
}

test("a forged or replayed callback is refused with a generic message", async ({ page }) => {
  await page.goto("/auth/callback?code=forged&state=forged");
  await expect(page).toHaveURL(/\/login\?error=failed/);
  await expect(page.locator("main").getByRole("alert")).toHaveText(/could not be completed/);
  await expect(page.locator("main").getByRole("alert")).not.toContainText(/state|nonce|pkce|forged|token/i);
  await page.goto("/tickets");
  await expect(page).toHaveURL(/\/login/);                    // and no session was created
});

test("a tampered session cookie is treated as signed out", async ({ page, context }) => {
  await signIn(page, "emma@acme.test");
  const c = (await context.cookies()).find((x) => x.name === "it_session")!;
  await context.addCookies([{ ...c, value: c.value.slice(0, -3) + "AAA" }]);
  await page.goto("/tickets");
  await expect(page).toHaveURL(/\/login/);
});

test("signing out requires a POST from our own pages (CSRF)", async ({ page, context }) => {
  await signIn(page, "emma@acme.test");
  const foreign = await page.request.post("/auth/logout", { headers: { origin: "https://evil.example" }, maxRedirects: 0 });
  expect(foreign.status()).toBe(403);
  expect((await context.cookies()).some((c) => c.name === "it_session" && c.value)).toBe(true);
  expect((await page.request.get("/auth/logout", { maxRedirects: 0 })).status()).toBe(405);
});

test("sign out ends the session", async ({ page, context }) => {
  await signIn(page, "emma@acme.test");
  await page.getByRole("button", { name: "Sign out" }).click();
  const confirm = page.getByRole("button", { name: /yes/i }); // the IdP asks to confirm
  if (await confirm.isVisible({ timeout: 5_000 }).catch(() => false)) await confirm.click();
  await page.waitForURL(/localhost:3100/);
  expect((await context.cookies()).some((c) => c.name === "it_session" && c.value)).toBe(false);
  await page.goto("/tickets");
  await expect(page).toHaveURL(/\/login/);
});

test("someone who signs in but has no IT account sees a clear message, and no data", async ({ page }) => {
  await signIn(page, "unknown@nowhere.test");
  await expect(page.getByRole("heading", { name: "Your account is not set up" })).toBeVisible();
  await expect(page.locator("main").getByRole("alert")).toContainText("contact your IT administrator");
  await expect(page.getByRole("navigation")).toHaveCount(0);
});

test("staff see the tenants they are assigned to and are labelled as IT staff", async ({ page }) => {
  await signIn(page, "agent@it.example");
  await expect(page.getByText("(IT staff)")).toBeVisible();
  const select = page.getByLabel("Customer");
  await expect(select.locator("option")).toHaveText(["Acme Ltd"]);   // Globex is not assigned
});
