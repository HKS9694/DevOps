export type Plan = { plan: string; plan_modules: string[]; enabled_modules: string[]; all_modules: string[] };
export type Risk = {
  score: number; formula: string; note: string; modules: string[];
  breakdown: Record<string, { open: number; points: number; by_severity: Record<string, number> }>;
};
export type HistoryPoint = { score: number; computed_at: string };
export type SecFinding = {
  id: number; module: string; severity: "critical" | "high" | "medium" | "low"; title: string; why: string; fix: string;
  status: "open" | "acknowledged" | "fixed" | "ignored"; can_fix: boolean; first_seen: string; last_seen: string;
};
export type SecScan = { id: number; module: string; status: string; reason: string | null; findings_new: number; findings_open: number; started_at: string; finished_at: string | null };

export const MODULE_LABEL: Record<string, string> = {
  leaks: "Leaked passwords", cloud: "Cloud", compliance: "Readiness", shadow_ai: "Shadow AI", keys: "API keys", backups: "Backups", agent_firewall: "AI agents",
};
export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;
export const SEVERITY_TEXT: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
export const STATUS_TEXT: Record<string, string> = { open: "Open", acknowledged: "Acknowledged", fixed: "Fixed", ignored: "Ignored" };
export const PLAN_TEXT: Record<string, string> = { free: "Free", starter: "Starter", pro: "Pro", msp: "MSP" };
export const STATUS_CHOICES = ["acknowledged", "fixed", "ignored", "open"] as const;

/** Only filter values the backend knows; anything hand-edited into the URL is dropped. */
export function cleanOverviewFilters(sp: Record<string, string | string[] | undefined>, modules: string[]) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const mod = one(sp.module);
  const severity = one(sp.severity);
  const status = one(sp.status);
  return {
    module: modules.includes(mod) ? mod : "",
    severity: (SEVERITY_ORDER as readonly string[]).includes(severity) ? severity : "",
    status: ["active", "open", "acknowledged", "fixed", "ignored"].includes(status) ? status : "active",
    page: Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000),
  };
}

/** A plain-language band for the score (the number is advisory; the band is just a reading aid). */
export function scoreBand(score: number): string {
  return score >= 90 ? "Looking good" : score >= 70 ? "Needs attention" : score >= 40 ? "Several problems" : "Serious problems";
}

export function fixNotice(status: number, detail: string): string {
  if (status === 409 && detail.includes("manager")) return "fix_no_manager";
  if (status === 409 && detail.includes("already")) return "fix_pending";
  if (status === 409) return "fix_unavailable";
  return status === 403 || status === 404 ? "forbidden" : "failed";
}
