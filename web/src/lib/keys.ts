export type KeyFlag = { code: string; severity: string; title: string; why: string; fix: string };
export type ManagedKey = {
  id: number; source: string; label: string; name: string; kind: string; status: string; created: string | null; last_used: string | null;
  privilege: string; privilege_detail: string; owner: { id: number; name: string; email: string } | null; flags: KeyFlag[];
};
export type KeySummary = {
  total: number; flags: Record<string, number>; unused_days: number; rotate_days: number;
  sources: { type: string; status: string; reason: string | null; last_synced_at: string | null }[];
};

export const SOURCE_TEXT: Record<string, string> = { aws_iam: "AWS access key", m365_apps: "Microsoft 365 app", google_apps: "Google app" };
export const FLAG_TEXT: Record<string, string> = { unused: "Not used", old: "Needs rotation", overprivileged: "Too much access", no_owner: "No owner" };
export const SEVERITY_STYLE: Record<string, string> = {
  critical: "bg-red-200 text-red-950 border-red-400", high: "bg-red-100 text-red-950 border-red-300",
  medium: "bg-amber-100 text-amber-950 border-amber-400", low: "bg-slate-100 text-slate-900 border-slate-300",
};
export const REASON_TEXT: Record<string, string> = {
  fake_failure: "could not be read", cannot_assume: "the read-only role could not be used", access_denied: "access was denied",
  throttled: "the provider asked us to slow down", unavailable: "the provider could not be reached", timeout: "timed out",
};

/** Only flag and source values the backend knows; anything hand-edited into the URL is dropped. */
export function cleanKeyFilters(sp: Record<string, string | string[] | undefined>) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const flag = one(sp.flag), source = one(sp.source);
  return {
    flag: Object.keys(FLAG_TEXT).includes(flag) ? flag : "",
    source: Object.keys(SOURCE_TEXT).includes(source) ? source : "",
    page: Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000),
  };
}

export function parseDays(value: FormDataEntryValue | null): number | null {
  const n = Number(value);
  return Number.isInteger(n) && n >= 7 && n <= 730 ? n : null;
}

export function keyNotice(status: number): string {
  return status === 403 || status === 404 ? "forbidden" : status === 409 ? "conflict" : status === 422 ? "invalid" : "failed";
}
