import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });
const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };
let token = "";
const ask = (tool: string, extra: Record<string, unknown> = {}) =>
  fetch(`${API}/agent/v1/authorize`, { method: "POST", headers: { "X-Agent-Token": token, "Content-Type": "application/json" }, body: JSON.stringify({ tool, summary: "from e2e", ...extra }) }).then((r) => r.json());

test.describe("AI Agent Firewall", () => {
  test.beforeAll(async () => {
    expect((await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "pro" }) })).ok).toBeTruthy();
  });
  test.afterAll(async () => {
    await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "free" }) });
  });

  test("register an agent (token shown once) and set tool rules, including the refused plain allow", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/agents");
    await expect(page.getByRole("heading", { name: "AI Agent Firewall" })).toBeVisible();
    await expect(page.getByText(/does not run the tool/)).toBeVisible();
    await page.getByLabel("Agent name").fill("Support assistant");
    await page.getByLabel(/Who approves its risky actions/).fill("boss@acme.test");
    await page.getByRole("button", { name: "Register agent" }).click();
    token = (await page.getByTestId("agent-token").innerText()).trim();
    expect(token).toMatch(/^agt_/);
    await page.reload();
    await expect(page.getByText(token)).toHaveCount(0);                                    // the secret is gone after reload
    await expect(page.getByRole("listitem").filter({ hasText: "Support assistant" })).toContainText("external");

    const rule = async (name: string, risk: string, ruleName: string) => {
      await page.getByLabel("Tool name").fill(name);
      await page.getByLabel("Risk", { exact: true }).selectOption(risk);
      await page.getByLabel("Rule", { exact: true }).selectOption(ruleName);
      await page.getByRole("button", { name: "Save rule" }).click();
    };
    await rule("pay_invoice", "high", "allow");
    await expect(page.getByText("High and critical tools cannot be set to plain allow")).toBeVisible();
    await rule("search_kb", "low", "allow");
    await expect(page.getByRole("status").first()).toContainText("Tool rule saved");
    await rule("send_bulk_email", "high", "approve");
    await rule("delete_user", "critical", "block");
    await expect(page.getByRole("table", { name: "Tool rules" })).toContainText("send_bulk_email");
  });

  test("the agent API answers allow, block and approval, and the log shows it without any text from the agent", async ({ page, browser }) => {
    expect((await ask("search_kb")).decision).toBe("allow");
    expect((await ask("delete_user", { untrusted_input: true })).reason).toBe("blocked_by_rule");
    expect((await ask("format_disk")).reason).toBe("unknown_tool");
    const pending = await ask("send_bulk_email");
    expect(pending.decision).toBe("pending_approval");
    const boss = await browser.newPage();
    await signIn(boss, "boss@acme.test", "/approvals");
    const req = boss.getByRole("listitem").filter({ hasText: "AI agent action" });
    await expect(req).toContainText("Support assistant");
    await expect(req).toContainText("send_bulk_email");
    await expect(req).toContainText("does not run it for the agent");
    await req.getByRole("button", { name: /Approve/ }).click();
    await boss.close();
    const get = () => fetch(`${API}/agent/v1/decisions/${pending.decision_id}`, { headers: { "X-Agent-Token": token } }).then((r) => r.json());
    expect((await get()).status).toBe("approved");
    expect((await get()).status).toBe("consumed");

    await signIn(page, "admin@acme.test", "/agents");
    await expect(page.getByTestId("summary")).toContainText("Requests");
    const log = page.getByRole("table", { name: "Agent requests" });
    await expect(log).toContainText("The rule blocks this tool");
    await expect(log).toContainText("Not a registered tool");
    await expect(log).toContainText("Sent for approval");
    await page.getByLabel("Outcome").selectOption("deny");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(page.getByRole("table", { name: "Agent requests" })).not.toContainText("Allowed");
    expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze()).violations).toEqual([]);
  });

  test("a new token replaces the old one, a disabled agent is refused, and an employee cannot open the page", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/agents");
    const card = page.getByRole("listitem").filter({ hasText: "Support assistant" });
    await card.getByRole("button", { name: /Create a new token for Support assistant/ }).click();
    const fresh = (await page.getByTestId("agent-token").innerText()).trim();
    expect(fresh).not.toBe(token);
    expect((await fetch(`${API}/agent/v1/authorize`, { method: "POST", headers: { "X-Agent-Token": token, "Content-Type": "application/json" }, body: JSON.stringify({ tool: "search_kb" }) })).status).toBe(401);
    token = fresh;
    expect((await ask("search_kb")).decision).toBe("allow");
    await page.goto("/agents");
    await page.getByRole("listitem").filter({ hasText: "Support assistant" }).getByLabel("Status").selectOption("disabled");
    await page.getByRole("button", { name: "Save Support assistant" }).click();
    await expect(page.getByRole("status").first()).toContainText("Agent saved");
    expect((await fetch(`${API}/agent/v1/authorize`, { method: "POST", headers: { "X-Agent-Token": token, "Content-Type": "application/json" }, body: JSON.stringify({ tool: "search_kb" }) })).status).toBe(401);
    const emma = await page.context().browser()!.newPage();
    await signIn(emma, "emma@acme.test", "/agents");
    await expect(emma.getByText(/available to company administrators/)).toBeVisible();
    await emma.close();
  });
});
