import { expect, test } from "@playwright/test";
import { seal } from "../src/lib/seal";
import { seed, signIn, createTicket, ticketIds, ticketStatus } from "./helpers";

const APP = "http://localhost:3100";
const SECRET = "e2e-auth-secret-at-least-32-characters-long";

test("a decision replayed from the wrong account is refused by the backend, not just hidden in the UI", async ({ browser }) => {
  const t = await createTicket("acme", "emma@acme.test", "Forgot my password, replay attack check");
  const bossCtx = await browser.newContext();
  const boss = await bossCtx.newPage();
  await signIn(boss, "boss@acme.test", "/approvals");
  const form = boss.getByRole("listitem").filter({ hasText: `#${t.id}` }).locator("form");
  const hidden = await form.locator("input[type=hidden]").evaluateAll((els) => els.map((e) => [e.getAttribute("name")!, e.getAttribute("value") ?? ""] as const));
  expect(hidden.length).toBeGreaterThan(1);                           // the action reference + the request id

  // The requester (not the approver) replays the approver's exact form with their own session.
  const emmaCtx = await browser.newContext();
  const emma = await emmaCtx.newPage();
  await signIn(emma, "emma@acme.test");
  const replay = await emmaCtx.request.post("/approvals", {
    multipart: { ...Object.fromEntries(hidden), decision: "approve" },
    headers: { origin: APP }, maxRedirects: 0,
  });
  expect(replay.status()).toBe(303);
  expect(replay.headers()["location"]).toContain("notice=forbidden");
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("waiting_approval");   // nothing happened

  // The same replay from IT staff (who can never approve) is ignored too.
  const staffCtx = await browser.newContext();
  await signIn(await staffCtx.newPage(), "agent@it.example");
  const staffReplay = await staffCtx.request.post("/approvals", {
    multipart: { ...Object.fromEntries(hidden), decision: "approve" }, headers: { origin: APP }, maxRedirects: 0,
  });
  expect(staffReplay.headers()["location"] ?? "").not.toContain("notice=approved");
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("waiting_approval");

  // The real approver can still decide it.
  await boss.getByRole("listitem").filter({ hasText: `#${t.id}` }).getByRole("button", { name: /Approve/ }).click();
  await expect(boss.getByRole("status").filter({ hasText: "Approved." })).toBeVisible();
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("resolved");
  await Promise.all([bossCtx.close(), emmaCtx.close(), staffCtx.close()]);
});

test("a request from another site cannot trigger a server action (Origin check)", async ({ browser }) => {
  const t = await createTicket("acme", "emma@acme.test", "Forgot my password, csrf check");
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await signIn(page, "boss@acme.test", "/approvals");
  const form = page.getByRole("listitem").filter({ hasText: `#${t.id}` }).locator("form");
  const hidden = await form.locator("input[type=hidden]").evaluateAll((els) => els.map((e) => [e.getAttribute("name")!, e.getAttribute("value") ?? ""] as const));
  const forged = await ctx.request.post("/approvals", {
    multipart: { ...Object.fromEntries(hidden), decision: "approve" }, headers: { origin: "https://evil.example" }, maxRedirects: 0,
  });
  expect(forged.status()).toBeGreaterThanOrEqual(400);
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("waiting_approval");
  await ctx.close();
});

test("staff can switch between their assigned customers, and only those", async ({ page }) => {
  await signIn(page, "agent2@it.example", "/tickets");
  const select = page.getByLabel("Customer");
  await expect(select.locator("option")).toHaveText(["Acme Ltd", "Globex Inc"]);
  await page.goto("/tickets?q=GLOBEX-ONLY");
  await expect(page.getByRole("status")).toHaveText("No tickets found.");           // Acme is selected
  await select.selectOption({ label: "Globex Inc" });
  await page.getByRole("button", { name: "Switch" }).click();
  await expect(page).toHaveURL(/\/tickets$/);                                       // the switch redirected
  await expect(page.getByLabel("Customer")).toHaveValue(String(seed().globex.id));
  await page.goto("/tickets?q=GLOBEX-ONLY");
  await expect(page.getByRole("table").getByText("GLOBEX-ONLY")).toBeVisible();
  await page.goto("/tickets?q=flickers");
  await expect(page.getByRole("status")).toHaveText("No tickets found.");           // Acme's data is not shown
});

test("a forged tenant cookie cannot widen a staff member's access", async ({ page, context }) => {
  await signIn(page, "agent@it.example", "/tickets");                              // assigned to Acme only
  const value = await seal({ t: seed().globex.id }, SECRET, "tenant", 3600);        // a validly sealed cookie
  await context.addCookies([{ name: "it_tenant", value, url: APP }]);
  await page.goto("/tickets?q=GLOBEX-ONLY");
  await expect(page.getByRole("status")).toHaveText("No tickets found.");
  await expect(page.getByLabel("Customer")).toHaveValue(String(seed().acme.id));
  const [gus] = await ticketIds("globex", "gus@globex.test");
  await page.goto(`/tickets/${gus}`);
  await expect(page.getByRole("heading", { name: "Not found" })).toBeVisible();
  await context.addCookies([{ name: "it_tenant", value: "garbage", url: APP }]);   // unreadable: ignored
  await page.goto("/tickets");
  await expect(page.getByLabel("Customer")).toHaveValue(String(seed().acme.id));
});

test("an expired or invalid access token sends the user back to sign in instead of an error page", async ({ page, context }) => {
  const value = await seal({ at: "not.a.real.token" }, SECRET, "session", 600);
  await context.addCookies([{ name: "it_session", value, url: APP }]);
  await page.goto("/tickets");
  await expect(page).toHaveURL(/localhost:4010/);                                   // at the IdP, signing in again
});

test("the sign-in redirect uses PKCE, state and nonce, and never trusts the Host header", async ({ request }) => {
  const r = await request.get("/auth/login?returnTo=%2Ftickets", {
    maxRedirects: 0, headers: { "x-forwarded-host": "evil.example", "x-forwarded-proto": "https" },
  });
  expect(r.status()).toBe(302);
  const url = new URL(r.headers()["location"]);
  expect(url.origin).toBe("http://localhost:4010");
  const q = url.searchParams;
  expect(q.get("response_type")).toBe("code");
  expect(q.get("client_id")).toBe("it-web");
  expect(q.get("redirect_uri")).toBe(`${APP}/auth/callback`);                       // from APP_URL only
  expect(q.get("scope")).toContain("openid");
  expect(q.get("code_challenge_method")).toBe("S256");
  expect(q.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(q.get("state")!.length).toBeGreaterThanOrEqual(20);
  expect(q.get("nonce")!.length).toBeGreaterThanOrEqual(20);
  expect(url.href).not.toContain("e2e-client-secret");                              // the secret never travels via the browser
  expect(q.get("prompt")).toBeNull();
  const setCookie = r.headers()["set-cookie"];
  expect(setCookie).toMatch(/it_oidc_tx=/);
  expect(setCookie).toMatch(/HttpOnly/i);
  expect(setCookie).toMatch(/SameSite=lax/i);
  expect(setCookie).toMatch(/Path=\/auth/i);
});

test("re-authentication forces a fresh password prompt", async ({ request }) => {
  const r = await request.get("/auth/login?reauth=1", { maxRedirects: 0 });
  const q = new URL(r.headers()["location"]).searchParams;
  expect(q.get("prompt")).toBe("login");
  expect(q.get("max_age")).toBe("0");
});
