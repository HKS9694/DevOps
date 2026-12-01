export type ShadowPolicy = {
  enabled: boolean; active: boolean; notice_version: string; notice_text: string; notice_confirmed: boolean;
  notice_confirmed_by: string | null; notice_confirmed_at: string | null;
  sites: { id: string; name: string; hosts: string[]; enabled: boolean }[];
  default_action: string; rule_actions: Record<string, string>;
  rules: { id: string; label: string; severity: string }[];
  keywords: string[]; bulk_email_threshold: number;
};
export type ShadowToken = { id: number; label: string; created_by: string; created_at: string; last_seen_at: string | null; revoked: boolean };
export type ShadowUsage = {
  days: number;
  sites: { site: string; name: string; people: number; visits: number; rule_hits: number }[];
  rules: { rule: string; label: string; count: number; blocked: number }[];
};

export const ACTION_TEXT: Record<string, string> = { allow: "Allow (do not check)", warn: "Warn, then let the person decide", mask: "Mask the sensitive part", block: "Block" };
export const ACTIONS = ["allow", "warn", "mask", "block"] as const;

export type PolicyBody = {
  enabled: boolean; confirm_notice: boolean; sites_disabled: string[]; default_action: string;
  rule_actions: Record<string, string>; keywords: string[]; bulk_email_threshold: number;
};

/** Turns the policy form into the API body, or says what is wrong. The backend validates again. */
export function policyFromForm(f: FormData, siteIds: string[], ruleIds: string[]): { body: PolicyBody } | { error: string } {
  const keywords: string[] = [];
  for (const raw of String(f.get("keywords") ?? "").split(/\r?\n/)) {
    const k = raw.trim();
    if (!k) continue;
    if (k.length < 2 || k.length > 64) return { error: "keyword_length" };
    if (!keywords.some((x) => x.toLowerCase() === k.toLowerCase())) keywords.push(k);
  }
  if (keywords.length > 50) return { error: "keyword_count" };
  const threshold = Number(f.get("bulk_email_threshold"));
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > 100) return { error: "threshold" };
  const pick = (v: FormDataEntryValue | null, fallback: string) => (typeof v === "string" && (ACTIONS as readonly string[]).includes(v) ? v : fallback);
  const rule_actions: Record<string, string> = {};
  for (const id of ruleIds) rule_actions[id] = pick(f.get(`rule_${id}`), "warn");
  const on = new Set(f.getAll("site").map(String));
  return {
    body: {
      enabled: f.get("enabled") === "yes", confirm_notice: f.get("confirm_notice") === "yes",
      sites_disabled: siteIds.filter((s) => !on.has(s)), default_action: pick(f.get("default_action"), "warn"),
      rule_actions, keywords, bulk_email_threshold: threshold,
    },
  };
}

/** The Chrome/Edge enterprise policy that installs the extension and hands it the token. */
export function deploySnippet(token = "<ENROLMENT TOKEN>"): string {
  return JSON.stringify({
    ExtensionSettings: { "<EXTENSION ID>": { installation_mode: "force_installed", update_url: "<UPDATE URL FROM YOUR STORE LISTING>" } },
    "3rdparty": { extensions: { "<EXTENSION ID>": { token } } },
  }, null, 2);
}
