/**
 * The owner console's pure helpers (no secrets, no server-only code, so they are unit tested).
 *
 * The console lives under a secret path prefix (OWNER_CONSOLE_PATH). Anything that is not that exact prefix answers like any other
 * missing page, so the console's existence is not confirmed to anyone who does not know the path.
 */
export const INTERNAL_PREFIX = "/owner-console";
const SLUG = /^[a-z0-9]{16,64}$/;

/** The secret prefix, or null when it is unset or too weak (the console is then switched off). */
export function consoleSlug(raw: string | undefined | null): string | null {
  const v = (raw ?? "").trim().replace(/^\/+|\/+$/g, "");
  return SLUG.test(v) ? v : null;
}

export type Route = { kind: "other" } | { kind: "hidden" } | { kind: "console"; rewriteTo: string };

/** How the proxy treats a path: the secret prefix maps to the internal route group; the internal path itself is never reachable directly. */
export function routeFor(pathname: string, slug: string | null): Route {
  if (pathname === INTERNAL_PREFIX || pathname.startsWith(INTERNAL_PREFIX + "/")) return { kind: "hidden" };
  if (slug && (pathname === `/${slug}` || pathname.startsWith(`/${slug}/`))) {
    const rest = pathname.slice(slug.length + 1);
    return { kind: "console", rewriteTo: INTERNAL_PREFIX + rest.replace(/\/$/, "") };
  }
  return { kind: "other" };
}

export function href(slug: string, sub = ""): string {
  return `/${slug}${sub}`;
}

export const PLANS = ["free", "starter", "pro", "msp"] as const;
export const PILOT_MODULES = [["leaks", "Leaked passwords"], ["cloud", "Cloud Watchdog"], ["compliance", "Readiness"]] as const;

export type Company = {
  id: number; name: string; status: "active" | "suspended"; plan: string;
  suspended_reason: string | null; suspended_at: string | null; created_at: string | null;
  contact: { name: string | null; email: string | null };
  modules: string[]; users: number; admins: number; chat: string | null; identity_provider: string | null;
  cloud_connections: { provider: string; status: string; reason: string | null }[];
  last_scan: { status: string; reason: string | null; at: string | null } | null;
  scan_schedules_on: number; open_findings: Record<"critical" | "high" | "medium" | "low", number>;
  pending_approvals: number; tickets_30d: number; notification_failures: number;
};
export type Enquiry = { id: number; kind: string; product: string; name: string; email: string; company: string; message: string; status: string; created_at: string };
export type AuditRow = { id: number; tenant_id: number; actor: string; event: string; detail: string; created_at: string };

export const NOTICE: Record<string, string> = {
  created: "Company created.", plan: "Plan changed.", module: "Module setting changed.", suspended: "Company suspended.", resumed: "Company resumed.",
  handled: "Enquiry marked as handled.", bad_input: "Please check the fields and try again.", confirm: "The company name you typed does not match, so nothing was changed.",
  reauth: "For your safety, sign in again to make changes.", failed: "That did not work. Nothing was changed.", missing: "That company was not found.",
};

/** Suspending needs the company's name typed exactly (case and surrounding spaces ignored), like deleting a repository. */
export function confirmMatches(typed: string, name: string): boolean {
  return typed.trim().toLowerCase() === name.trim().toLowerCase() && name.trim() !== "";
}

export function cleanText(v: FormDataEntryValue | null, max: number): string {
  return String(v ?? "").trim().slice(0, max);
}

/** The ordered checklist shown after a company is created: what its administrator must do next. */
export const NEXT_STEPS = [
  "Make sure the administrator's email exists in your identity provider with the email marked verified.",
  "Send them the dashboard address. They sign in with that account and see their company.",
  "They connect Slack or Teams and their identity provider in their own dashboard. You never need their passwords or keys.",
  "Set the plan here when they sign up. Cloud scans, leaked-password alerts and the rest follow the plan.",
];
