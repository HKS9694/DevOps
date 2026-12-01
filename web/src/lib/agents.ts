export type AgentRow = {
  id: number; name: string; status: string; internal: boolean; approver: { name: string; email: string } | null; approver_ok: boolean;
  last_seen_at: string | null; week: { allow: number; deny: number; pending_approval: number };
};
export type ToolRow = { name: string; risk: string; rule: string; effective_rule: string; per_hour: number | null; per_day: number | null; description: string };
export type ToolsView = { tools: ToolRow[]; suggested: { name: string; risk: string; rule: string; description: string }[] };
export type AgentAction = { id: number; agent: string; agent_id: number; tool: string; risk: string; decision: string; reason: string; untrusted: boolean; summary: string; at: string };
export type AgentSummary = { agents: number; week: { requests: number; allowed: number; blocked: number; sent_for_approval: number }; waiting_for_approval: number };

export const RISKS = ["low", "medium", "high", "critical"] as const;
export const RULE_TEXT: Record<string, string> = { allow: "Allow", approve: "Needs approval", block: "Block" };
export const RISK_STYLE: Record<string, string> = {
  critical: "bg-red-200 text-red-950 border-red-400", high: "bg-red-100 text-red-950 border-red-300",
  medium: "bg-amber-100 text-amber-950 border-amber-400", low: "bg-green-100 text-green-950 border-green-400",
};
export const DECISION_TEXT: Record<string, string> = { allow: "Allowed", deny: "Blocked", pending_approval: "Sent for approval" };
export const DECISION_STYLE: Record<string, string> = {
  allow: "bg-green-100 text-green-950 border-green-400", deny: "bg-red-100 text-red-950 border-red-300", pending_approval: "bg-amber-100 text-amber-950 border-amber-400",
};
export const REASON_TEXT: Record<string, string> = {
  allowed: "Allowed by the rule", blocked_by_rule: "The rule blocks this tool", unknown_tool: "Not a registered tool", invalid_tool: "Invalid tool name",
  rate_limited: "Over its rate limit", no_approver: "Needs approval but no approver is set up", approval_required: "The rule needs approval",
  untrusted_input: "Influenced by untrusted content",
};
export const TOOL_NAME = /^[a-z][a-z0-9_.:-]{0,63}$/;

/** High and critical tools can never be plain "allow". The backend enforces this again. */
export function ruleChoices(risk: string): string[] {
  return risk === "high" || risk === "critical" ? ["approve", "block"] : ["allow", "approve", "block"];
}

export function limit(value: FormDataEntryValue | null): number | null | "bad" {
  const s = String(value ?? "").trim();
  if (s === "") return null;
  const n = Number(s);
  return Number.isInteger(n) && n >= 1 && n <= 100000 ? n : "bad";
}

export function toolFromForm(f: FormData) {
  const name = String(f.get("name") ?? "").trim();
  const risk = String(f.get("risk") ?? "");
  const rule = String(f.get("rule") ?? "");
  const ph = limit(f.get("per_hour")), pd = limit(f.get("per_day"));
  if (!TOOL_NAME.test(name)) return { error: "bad_name" } as const;
  if (!(RISKS as readonly string[]).includes(risk) || !ruleChoices(risk).includes(rule)) return { error: "bad_rule" } as const;
  if (ph === "bad" || pd === "bad") return { error: "bad_limit" } as const;
  return { name, body: { risk, rule, per_hour: ph, per_day: pd, description: String(f.get("description") ?? "").trim().slice(0, 200) } } as const;
}

export function cleanActionFilters(sp: Record<string, string | string[] | undefined>) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const decision = one(sp.decision), agent = one(sp.agent);
  return { decision: Object.keys(DECISION_TEXT).includes(decision) ? decision : "", agent: /^[0-9]{1,9}$/.test(agent) ? agent : "",
    page: Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000) };
}

export function agentNotice(status: number, detail: string): string {
  if (status === 409 && detail.includes("already exists")) return "duplicate";
  if (status === 409) return "limit";
  if (status === 422 && detail.includes("approver")) return "bad_approver";
  return status === 422 ? "invalid" : status === 403 || status === 404 ? "forbidden" : "failed";
}
