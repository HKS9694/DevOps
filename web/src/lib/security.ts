export type Domain = {
  id: number; domain: string; status: "pending" | "verified" | "unverified"; verified_at: string | null;
  dns?: { record_type: string; record_name: string; record_value: string };
  token_expires_at?: string | null; token_expired?: boolean;
};
export type Exposure = {
  id: number; email: string; breach: string; breach_date: string | null; data_classes: string[];
  severity: "high" | "medium" | "low"; status: "new" | "acknowledged"; first_seen_at: string | null;
};
export type LeakSettings = { notify_users: boolean; auto_reset: boolean; revoke_sessions: boolean };

export const SEVERITY_LABEL: Record<string, string> = { high: "High", medium: "Medium", low: "Low", none: "None found" };
export const SEVERITY_OPTIONS = ["high", "medium", "low"];
export const DOMAIN_STATUS_LABEL: Record<string, string> = {
  pending: "Waiting for DNS record",
  verified: "Verified",
  unverified: "Record no longer found",
};

/** Only the filter values the backend knows; anything hand-edited into the URL is dropped. */
export function cleanSecurityFilters(sp: Record<string, string | string[] | undefined>) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const severity = one(sp.severity);
  const status = one(sp.status);
  return {
    severity: SEVERITY_OPTIONS.includes(severity) ? severity : "",
    status: status === "new" || status === "acknowledged" ? status : "",
    page: Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000),
  };
}

/** Settings as submitted by a checkbox form: signing out everywhere only makes sense with resets. */
export function settingsFromForm(f: FormData): LeakSettings {
  const auto_reset = f.get("auto_reset") === "yes";
  return { notify_users: f.get("notify_users") === "yes", auto_reset, revoke_sessions: auto_reset && f.get("revoke_sessions") === "yes" };
}
