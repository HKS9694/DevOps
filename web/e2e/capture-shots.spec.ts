import { test } from "@playwright/test";
import { API, createTicket, seed, signIn } from "./helpers";

/**
 * Not a test: re-captures the product screens used on the website (run by hand, then scripts/optimise-screens.py).
 *   CAPTURE_SHOTS=1 PW_CHROMIUM_PATH=... npx playwright test e2e/capture-shots.spec.ts --project=desktop
 * Only the demo company's example data appears in them.
 */
test.skip(!process.env.CAPTURE_SHOTS, "set CAPTURE_SHOTS=1 to capture the website images");
test.use({ viewport: { width: 1280, height: 800 } });
const A = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };

test("capture", async ({ page, browser }) => {
  const s = seed().acme;
  await fetch(`${API}/admin/tenants/${s.id}/plan`, { method: "PUT", headers: A, body: JSON.stringify({ plan: "pro" }) });
  const h = { "X-API-Key": s.api_key, "X-User-Email": "admin@acme.test", "Content-Type": "application/json" };
  for (const t of ["I forgot my password, please reset it", "Can I get access to the finance shared drive?", "My laptop screen is flickering since the update", "The meeting room display will not connect"])
    await createTicket("acme", "emma@acme.test", t);
  const OUT = "e2e/.tmp/shots";
  // the helpdesk screens first, so they show only helpdesk tickets
  await signIn(page, "admin@acme.test", "/tickets");
  await page.waitForLoadState("networkidle");
  await page.screenshot({ path: `${OUT}/tickets.png` });
  const boss = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  await signIn(boss, "boss@acme.test", "/approvals");
  await boss.waitForLoadState("networkidle");
  await boss.screenshot({ path: `${OUT}/approvals.png` });
  await boss.close();
  await fetch(`${API}/security/aws`, { method: "PUT", headers: h, body: JSON.stringify({ account_id: "123456789012", role_arn: "arn:aws:iam::123456789012:role/e2e-ok" }) });
  await fetch(`${API}/security/keys/sync`, { method: "POST", headers: h });
  await fetch(`${API}/security/backups/sync`, { method: "POST", headers: h });
  for (const [n, r, u] of [["search_knowledge_base", "low", "allow"], ["send_bulk_email", "high", "approve"], ["delete_user", "critical", "block"]]) await fetch(`${API}/security/agents/tools/${n}`, { method: "PUT", headers: h, body: JSON.stringify({ risk: r, rule: u }) });
  const ag = await (await fetch(`${API}/security/agents`, { method: "POST", headers: h, body: JSON.stringify({ name: "Support assistant", approver_email: "boss@acme.test" }) })).json();
  for (const t of ["search_knowledge_base", "search_knowledge_base", "delete_user", "send_bulk_email", "format_disk"]) await fetch(`${API}/agent/v1/authorize`, { method: "POST", headers: { "X-Agent-Token": ag.token, "Content-Type": "application/json" }, body: JSON.stringify({ tool: t }) });

  for (const [n, p] of [["overview", "/overview"], ["agents", "/agents"], ["keys", "/keys"]]) {
    await page.goto(p);
    await page.waitForLoadState("networkidle");
    await page.screenshot({ path: `${OUT}/${n}.png` });
  }
});
