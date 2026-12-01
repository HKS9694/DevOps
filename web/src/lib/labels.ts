/** Plain-language labels. Colour is never the only signal: every badge also carries its text. */
export const STATUS_LABEL: Record<string, string> = {
  open: "Open",
  waiting_approval: "Waiting for approval",
  escalated: "With the IT team",
  resolved: "Resolved",
};

export const CATEGORY_LABEL: Record<string, string> = {
  password_reset: "Password reset",
  access_request: "Access request",
  hardware: "Hardware",
  software: "Software",
  other: "Other",
  account_admin: "Account change",
  security_alert: "Security alert",
};

export const ACTION_LABEL: Record<string, string> = {
  password_reset: "Password reset",
  add_to_group: "Add to group",
  remove_from_group: "Remove from group",
  disable_account: "Disable account",
  enable_account: "Enable account",
  disable_key: "Disable access key",
  restore_test: "Test restore of a backup",
  agent_action: "AI agent action",
};

export const APPROVAL_STATUS_LABEL: Record<string, string> = {
  pending: "Waiting for a decision",
  done: "Approved and applied",
  rejected: "Rejected",
  expired: "Expired",
  failed: "Approved, but the change failed",
};

const EVENT_LABEL: Record<string, string> = {
  "ticket.created": "Ticket created",
  "ticket.escalated": "Passed to the IT team",
  "ticket.resolved": "Resolved",
  "ticket.secret_redacted": "Sensitive text was removed",
  "action.requested": "Approval requested",
  "action.approved": "Approved",
  "action.rejected": "Rejected",
  "action.executed": "Change applied",
  "action.failed": "Change failed",
  "action.expired": "Approval expired",
  "qa.scored": "Quality score recorded",
  "staff.viewed_ticket": "Viewed by IT staff",
};

export function eventLabel(event: string): string {
  return EVENT_LABEL[event] ?? event;
}

export const STATUS_OPTIONS = Object.keys(STATUS_LABEL);
export const CATEGORY_OPTIONS = Object.keys(CATEGORY_LABEL);

const fmt = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

/** Server-rendered, so the zone is fixed and stated; no client/server mismatch. */
export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "–";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "–" : `${fmt.format(d)} UTC`;
}

export function excerpt(text: string, max = 90): string {
  const one = text.replace(/\s+/g, " ").trim();
  return one.length > max ? one.slice(0, max - 1).trimEnd() + "…" : one;
}

/** Keeps only filter values we know, so a hand-edited URL can never produce a backend error. */
export function cleanFilters(sp: Record<string, string | string[] | undefined>) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const status = one(sp.status);
  const category = one(sp.category);
  const q = one(sp.q).trim().slice(0, 100);
  const page = Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000);
  return {
    status: STATUS_OPTIONS.includes(status) ? status : "",
    category: CATEGORY_OPTIONS.includes(category) ? category : "",
    q,
    page,
  };
}
