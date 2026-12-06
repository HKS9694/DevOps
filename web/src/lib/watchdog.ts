export type Connection =
  | { connected: false; status?: undefined; trust_account_id: string | null; available?: boolean; role_name?: string }
  | {
      connected: boolean; status: "pending" | "connected" | "rejected" | "error"; account_id: string; role_arn: string; regions: string[];
      external_id: string; reasons: string[]; last_checked_at: string | null; trust_account_id: string | null;
      available: boolean; role_name: string; launch_url?: string | null;
    };
export type Finding = {
  id: number; category: "security" | "cost"; check_id: string; title: string; why: string; fix: string; resource: string;
  region: string; severity: "high" | "medium" | "low"; status: "new" | "acknowledged" | "resolved";
  est_monthly_saving_cents: number | null; currency: string; provider: Provider; account_ref: string; first_seen_at: string; last_seen_at: string;
};
export type Provider = "aws" | "azure";
export const PROVIDER_LABEL: Record<string, string> = { aws: "AWS", azure: "Azure" };
export type Scan = { id: number; status: string; reason: string | null; findings_new: number; findings_open: number; started_at: string; finished_at: string | null };
export type Summary = {
  open_security: { high: number; medium: number; low: number }; open_cost: number; est_monthly_saving_cents: number;
  savings_by_currency: Record<string, number>; open_by_provider: Record<string, number>; advisory_score: number; note: string;
};

export const CONN_LABEL: Record<string, string> = {
  pending: "Not checked yet",
  connected: "Connected, read-only role confirmed",
  rejected: "Role rejected: it allows more than reading",
  error: "Could not check the role",
};

/** Plain-language text for the short reason codes the backend stores. */
export function reasonText(code: string): string {
  if (code.startsWith("allows:")) return `The role's policy allows “${code.slice(7)}”, which is more than read-only access.`;
  if (code.startsWith("can:")) return `The role can perform “${code.slice(4)}”, which is more than read-only access.`;
  if (code.startsWith("security:") || code.startsWith("cost:")) return `${code.startsWith("cost:") ? "Cost checks" : "Security checks"} did not complete (${code.split(":")[1].replace(/_/g, " ")}).`;
  const fixed: Record<string, string> = {
    cannot_assume: "AWS refused to let us use the role. If you have just created the stack, give it a minute. Otherwise check the account number and that the stack used the external id shown under “Other ways to create the role”.",
    access_denied: "The role is missing a read permission the checks need.",
    throttled: "AWS asked us to slow down. Try again in a few minutes.",
    unavailable: "AWS could not be reached. Try again later.",
    timeout: "AWS took too long to answer. Try again later.",
    invalid_response: "AWS returned something we could not read.",
    unreadable_policy: "A policy on the role could not be read.",
  };
  return fixed[code] ?? "The check could not be completed.";
}

export function dollars(cents: number | null | undefined): string {
  return cents == null ? "" : `$${(cents / 100).toFixed(2)}`;
}

/** An amount in its own currency ("GBP 12.00"), never converted. The code is shown, not a symbol, so nothing is mistaken for dollars. */
export function money(cents: number | null | undefined, currency: string): string {
  if (cents == null) return "";
  const code = /^[A-Z]{3}$/.test(currency) ? currency : "USD";
  return code === "USD" ? dollars(cents) : `${code} ${(cents / 100).toFixed(2)}`;
}

/** "$8.00 + GBP 15.00" for the summary: one figure per currency, never added together. */
export function savingsLine(byCurrency: Record<string, number> | undefined): string {
  const parts = Object.entries(byCurrency ?? {}).filter(([, c]) => c > 0).sort(([a], [b]) => a.localeCompare(b)).map(([cur, c]) => money(c, cur));
  return parts.length ? parts.join(" + ") : "$0.00";
}

/** Same idea as the other pages: only filter values the backend knows. */
export function cleanCloudFilters(sp: Record<string, string | string[] | undefined>) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const category = one(sp.category);
  const severity = one(sp.severity);
  const provider = one(sp.provider);
  return {
    provider: provider === "aws" || provider === "azure" ? provider : "",
    category: category === "security" || category === "cost" ? category : "",
    severity: ["high", "medium", "low"].includes(severity) ? severity : "",
    page: Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000),
  };
}

export const REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d$/;

/** AWS regions offered as a checklist. `default` marks the ones we check when the company chooses none. */
export const AWS_REGIONS: { code: string; label: string; default?: boolean }[] = [
  { code: "ap-south-1", label: "Asia Pacific (Mumbai)", default: true },
  { code: "ap-south-2", label: "Asia Pacific (Hyderabad)" },
  { code: "ap-southeast-1", label: "Asia Pacific (Singapore)" },
  { code: "ap-southeast-2", label: "Asia Pacific (Sydney)" },
  { code: "ap-northeast-1", label: "Asia Pacific (Tokyo)" },
  { code: "ap-northeast-2", label: "Asia Pacific (Seoul)" },
  { code: "us-east-1", label: "US East (N. Virginia)", default: true },
  { code: "us-east-2", label: "US East (Ohio)" },
  { code: "us-west-1", label: "US West (N. California)" },
  { code: "us-west-2", label: "US West (Oregon)" },
  { code: "ca-central-1", label: "Canada (Central)" },
  { code: "eu-west-1", label: "Europe (Ireland)" },
  { code: "eu-west-2", label: "Europe (London)" },
  { code: "eu-west-3", label: "Europe (Paris)" },
  { code: "eu-central-1", label: "Europe (Frankfurt)" },
  { code: "eu-north-1", label: "Europe (Stockholm)" },
  { code: "me-south-1", label: "Middle East (Bahrain)" },
  { code: "sa-east-1", label: "South America (Sao Paulo)" },
  { code: "af-south-1", label: "Africa (Cape Town)" },
];
export const MAX_REGIONS = 6;

/** The regions ticked in the form: unique, each a real region name, at most six; null if anything is wrong. */
export function regionsFromForm(values: FormDataEntryValue[]): string[] | null {
  const list = [...new Set(values.map((v) => String(v).trim()).filter(Boolean))];
  return list.length <= MAX_REGIONS && list.every((p) => REGION_RE.test(p)) ? list : null;
}

/** "ap-south-1, us-east-1" -> list, or null if any entry is not a region (or there are too many). */
export function parseRegions(text: string): string[] | null {
  const parts = text.split(/[\s,]+/).filter(Boolean);
  return parts.length <= 6 && parts.every((p) => REGION_RE.test(p)) ? parts : null;
}
