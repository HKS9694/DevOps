/** Scan schedules on the Cloud page. The backend is the authority and checks everything again; this only
 *  turns the form into the request and refuses obvious mistakes early with a plain message. */
export type Kind = "security" | "cost";
export type Schedule = {
  kind: Kind; enabled: boolean; frequency: "daily" | "weekly" | "monthly" | "interval"; times: string[]; weekdays: number[];
  month_rule: string; interval_hours: number | null; next_run_at: string | null; last_run_at: string | null;
  last_status: string | null; runs_per_month: number; cost_note: string | null;
};
export type ScheduleList = { timezone: string; min_gap_hours: number; schedules: Schedule[] };
export type ScheduleRun = { kind: Kind; at: string; status: "ran" | "skipped" | "failed"; reason: string | null };

export const KIND_LABEL: Record<Kind, string> = { security: "Security checks", cost: "Cost checks" };
export const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const TIME = /^([01]\d|2[0-3]):([0-5]\d)$/;

export function parseTimes(raw: string): string[] | null {
  const parts = raw.split(/[\s,;]+/).filter(Boolean);
  if (parts.length === 0 || parts.length > 6 || !parts.every((t) => TIME.test(t))) return null;
  return [...new Set(parts)].sort();
}

/** Time choices for the "At" dropdowns: every 30 minutes on the 24-hour clock. */
export const TIME_OPTIONS: string[] = Array.from({ length: 48 }, (_, i) => `${String(Math.floor(i / 2)).padStart(2, "0")}:${i % 2 ? "30" : "00"}`);
export const MAX_TIME_SLOTS = 3;
/** Hours between scans offered for "every few hours" (never below the minimum gap). */
export function intervalOptions(minGapHours: number): number[] {
  return [3, 4, 6, 8, 12, 24, 48, 72, 168].filter((h) => h >= Math.max(1, minGapHours));
}

/** The values of the "At" dropdowns -> sorted unique times; empty slots are ignored; null when none or invalid. */
export function timesFromSlots(values: string[]): string[] | null {
  const picked = values.map((v) => v.trim()).filter(Boolean);
  if (picked.length === 0 || picked.length > MAX_TIME_SLOTS || !picked.every((t) => TIME.test(t))) return null;
  return [...new Set(picked)].sort();
}

/** The notice code for a form that cannot be sent, or the request body. Mirrors the backend rules. */
export function scheduleBody(form: FormData, minGapHours: number): { body: Record<string, unknown> } | { error: string } {
  const frequency = String(form.get("frequency") ?? "");
  if (frequency === "interval") {
    const n = Number(form.get("interval_hours"));
    if (!Number.isInteger(n) || n < 1 || n > 744) return { error: "bad_interval" };
    if (n < minGapHours) return { error: "too_frequent" };
    return { body: { frequency, interval_hours: n } };
  }
  if (!["daily", "weekly", "monthly"].includes(frequency)) return { error: "bad_schedule" };
  const slots = ["time_1", "time_2", "time_3"];
  const times = slots.some((k) => form.has(k)) ? timesFromSlots(slots.map((k) => String(form.get(k) ?? ""))) : parseTimes(String(form.get("times") ?? ""));
  if (!times) return { error: "bad_times" };
  const mins = times.map((t) => Number(t.slice(0, 2)) * 60 + Number(t.slice(3)));
  const steps = mins.slice(1).map((m, i) => m - mins[i]!);
  if (frequency === "daily" && mins.length > 1) steps.push(mins[0]! + 1440 - mins[mins.length - 1]!);
  if (steps.some((s) => s < minGapHours * 60)) return { error: "too_frequent" };
  if (frequency === "daily") return { body: { frequency, times } };
  if (frequency === "weekly") {
    const days = form.getAll("weekdays").map(Number).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6);
    return days.length ? { body: { frequency, times, weekdays: [...new Set(days)].sort() } } : { error: "bad_weekdays" };
  }
  const type = String(form.get("month_type") ?? "");
  if (type === "last") return { body: { frequency, times, month_rule: "last" } };
  if (type === "first") {
    const d = Number(form.get("month_weekday"));
    return Number.isInteger(d) && d >= 0 && d <= 6 ? { body: { frequency, times, month_rule: `first:${d}` } } : { error: "bad_schedule" };
  }
  const day = Number(form.get("month_day"));
  return type === "date" && Number.isInteger(day) && day >= 1 && day <= 31 ? { body: { frequency, times, month_rule: `date:${day}` } } : { error: "bad_schedule" };
}

/** One plain sentence for a stored schedule, in the company's own words (times are in the company time zone). */
export function describeSchedule(s: Pick<Schedule, "frequency" | "times" | "weekdays" | "month_rule" | "interval_hours">): string {
  const at = s.times.join(", ");
  if (s.frequency === "interval") return `Every ${s.interval_hours} hour${s.interval_hours === 1 ? "" : "s"}`;
  if (s.frequency === "daily") return `Every day at ${at}`;
  if (s.frequency === "weekly") return `Every ${s.weekdays.map((d) => WEEKDAYS[d] ?? "?").join(" and ")} at ${at}`;
  const [kind, arg] = s.month_rule.split(":");
  if (kind === "last") return `On the last day of each month at ${at}`;
  if (kind === "first") return `On the first ${WEEKDAYS[Number(arg)] ?? "?"} of each month at ${at}`;
  return `On day ${arg} of each month at ${at}${Number(arg) > 28 ? " (the last day in shorter months)" : ""}`;
}

export function formatInZone(iso: string | null | undefined, zone: string): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  try {
    return new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: zone }).format(d);
  } catch {
    return "–";
  }
}

export const RUN_TEXT: Record<string, string> = { ran: "Ran", skipped: "Skipped", failed: "Failed" };
export const RUN_REASON: Record<string, string> = {
  already_running: "another scan was still running", too_soon: "a scan of this kind ran recently", no_connection: "no AWS connection",
  role_not_ok: "the read-only role could not be confirmed", error: "an unexpected error",
};
export function runReason(code: string | null): string {
  if (!code) return "";
  if (code.startsWith("security:") || code.startsWith("cost:")) return `the scan did not complete (${code.split(":")[1]!.replace(/_/g, " ")})`;
  return RUN_REASON[code] ?? "the scan could not be completed";
}

/** Names people look for. Browsers list some of these under an older alias (for example Asia/Calcutta), so they are always offered. */
const COMMON_ZONES = [
  "UTC", "Asia/Kolkata", "Asia/Dubai", "Asia/Singapore", "Asia/Tokyo", "Asia/Karachi", "Asia/Dhaka", "Asia/Colombo", "Asia/Kathmandu",
  "Europe/London", "Europe/Dublin", "Europe/Paris", "Europe/Berlin", "Europe/Madrid", "Europe/Amsterdam", "Europe/Zurich", "Europe/Stockholm",
  "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "America/Toronto", "America/Sao_Paulo",
  "Australia/Sydney", "Australia/Melbourne", "Pacific/Auckland", "Africa/Johannesburg", "Africa/Lagos", "Africa/Nairobi",
];

/** Zone names for the picker: the common ones, what this server knows, and always the current one. */
export function zoneChoices(current: string): string[] {
  let all: string[] = [];
  try {
    all = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? [];
  } catch {
    all = [];
  }
  const set = new Set([...COMMON_ZONES, ...all, current]);
  return [...set].sort();
}

export function scheduleNotice(status: number): string {
  return status === 403 || status === 404 ? "forbidden" : status === 422 ? "bad_schedule" : "failed";
}
