import fs from "node:fs";
import path from "node:path";
import { test } from "@playwright/test";
import { API, createTicket, runQaJob, seed, signIn } from "./helpers";

/**
 * Not a test: full-page screenshots of every page of the three products, for the PDFs in docs/ui-pdf/.
 *   CAPTURE_PDF=1 PW_CHROMIUM_PATH=... npx playwright test e2e/capture-pdf.spec.ts --project=desktop
 * Then: python3 scripts/make-ui-pdfs.py. Only the demo company's example data appears.
 */
test.skip(!process.env.CAPTURE_PDF, "set CAPTURE_PDF=1 to capture the UI pages");
test.use({ viewport: { width: 1280, height: 800 } });
test.setTimeout(240_000);

const A = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };
const OUT = path.join(import.meta.dirname, ".tmp", "pdf");

async function put(url: string, h: Record<string, string>, body: unknown, method = "POST") {
  try { return await fetch(`${API}${url}`, { method, headers: h, body: JSON.stringify(body) }); } catch { return undefined; }
}

test("capture every page", async ({ page, browser }) => {
  fs.rmSync(OUT, { recursive: true, force: true });
  for (const d of ["shapes", "esyit", "secure"]) fs.mkdirSync(path.join(OUT, d), { recursive: true });
  const shot = async (p: typeof page, dir: string, n: string, url: string) => {
    await p.goto(url);
    await p.waitForLoadState("networkidle");
    // images below the fold load on scroll; walk down the page so none is blank in the full-page shot
    await p.evaluate(async () => { for (let y = 0; y < document.body.scrollHeight; y += 500) { window.scrollTo(0, y); await new Promise((r) => setTimeout(r, 60)); } window.scrollTo(0, 0); });
    await p.waitForLoadState("networkidle");
    await p.screenshot({ path: path.join(OUT, dir, `${n}.png`), fullPage: true });
  };

  // 1. the company website (no sign-in)
  for (const [n, u] of [
    ["01-home", "/"], ["02-esyit-manage", "/products/esyit-manage"], ["03-esyit-manage-how-to-use", "/products/esyit-manage/how-to-use"],
    ["04-esysecure-watch", "/products/esysecure-watch"], ["05-esysecure-watch-how-to-use", "/products/esysecure-watch/how-to-use"],
    ["06-services", "/services"], ["07-contact", "/contact"], ["08-login-chooser", "/login"], ["09-login-esyit-manage", "/login/esyit-manage"],
    ["10-login-esysecure-watch", "/login/esysecure-watch"], ["11-privacy", "/privacy"], ["12-terms", "/terms"],
  ] as const) await shot(page, "shapes", n, u);

  // 2. demo data
  const s = seed().acme;
  await put(`/admin/tenants/${s.id}/plan`, A, { plan: "pro" }, "PUT");
  const h = { "X-API-Key": s.api_key, "X-User-Email": "admin@acme.test", "Content-Type": "application/json" };
  const ids: number[] = [];
  for (const t of ["I forgot my password, please reset it", "Can I get access to the finance shared drive?", "My laptop screen is flickering since the update", "The meeting room display will not connect"])
    ids.push((await createTicket("acme", "emma@acme.test", t)).id);
  await runQaJob().catch(() => undefined);

  await put("/security/aws", h, { account_id: "123456789012", role_arn: "arn:aws:iam::123456789012:role/e2e-ok" }, "PUT");
  await put("/security/aws/check", h, {});
  await put("/security/aws/scan", h, {});
  await put("/security/keys/sync", h, {});
  await put("/security/backups/sync", h, {});
  for (const [n, r, u] of [["search_knowledge_base", "low", "allow"], ["send_bulk_email", "high", "approve"], ["delete_user", "critical", "block"]]) await put(`/security/agents/tools/${n}`, h, { risk: r, rule: u }, "PUT");
  const ag = await (await put("/security/agents", h, { name: "Support assistant", approver_email: "boss@acme.test" }))?.json().catch(() => null);
  if (ag?.token) for (const t of ["search_knowledge_base", "search_knowledge_base", "delete_user", "send_bulk_email", "format_disk"])
    await put("/agent/v1/authorize", { "X-Agent-Token": ag.token, "Content-Type": "application/json" }, { tool: t });
  await put("/security/shadow-ai/policy", h, { enabled: true, confirm_notice: true, rule_actions: { aadhaar: "block" }, keywords: ["Project Falcon"] }, "PUT");
  const tok = await (await put("/security/shadow-ai/tokens", h, { label: "Office laptops" }))?.json().catch(() => null);
  if (tok?.token) await put("/extension/events", { "X-Extension-Token": tok.token, "Content-Type": "application/json" },
    { user_email: "emma@acme.test", events: [{ site: "chatgpt", rule: "aadhaar", action: "blocked", count: 2 }, { site: "chatgpt", rule: "site_use", action: "seen" }, { site: "claude", rule: "site_use", action: "seen" }] });
  // 3. EsyIT Manage
  await page.context().clearCookies();
  await signIn(page, "admin@acme.test", "/tickets");
  await shot(page, "esyit", "01-tickets", "/tickets");
  await shot(page, "esyit", "02-ticket-detail", `/tickets/${ids[0]}`);
  await shot(page, "esyit", "03-quality-report", "/qa");
  await shot(page, "esyit", "04-settings", "/settings");
  const boss = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  await signIn(boss, "boss@acme.test", "/approvals");
  await shot(boss, "esyit", "05-approvals", "/approvals");
  await boss.close();

  // 4. EsySecure Watch
  // a verified domain and a leak record (the e2e backend uses fake DNS and a fake breach source)
  await page.goto("/security");
  await page.getByLabel("Add a domain").fill("leaky-e2e.com");
  await page.getByRole("button", { name: "Add domain" }).click();
  await page.getByRole("button", { name: /Check now/ }).click().catch(() => undefined);
  await put("/admin/leaks/run", A, {});
  await shot(page, "secure", "01-overview", "/overview");
  await shot(page, "secure", "02-leaked-passwords", "/security");
  await shot(page, "secure", "03-cloud-watchdog", "/cloud");
  await page.goto("/compliance");
  for (const f of ["baseline", "india"]) await page.locator(`#fw-${f}`).check();
  await page.getByLabel(/Main country/).fill("in");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.waitForLoadState("networkidle");
  await page.screenshot({ path: path.join(OUT, "secure", "04-readiness.png"), fullPage: true });
  await page.getByRole("button", { name: "Start a new assessment" }).click();
  await page.waitForURL(/\/compliance\/\d+/);
  const own = page.locator('li[id^="c-"]').first();
  await own.getByLabel(/^Yes for /).check({ timeout: 5000 }).catch(() => undefined);
  await own.getByRole("button", { name: /Save answer/ }).click({ timeout: 5000 }).catch(() => undefined);
  await page.waitForLoadState("networkidle");
  await page.screenshot({ path: path.join(OUT, "secure", "05-readiness-assessment.png"), fullPage: true });
  for (const [n, u] of [["06-shadow-ai-guard", "/shadow-ai"], ["07-api-key-watch", "/keys"], ["08-backup-verifier", "/backups"], ["09-ai-agent-firewall", "/agents"]] as const) await shot(page, "secure", n, u);
});
