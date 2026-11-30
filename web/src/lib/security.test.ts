import { describe, expect, it } from "vitest";
import { cleanSecurityFilters, settingsFromForm } from "./security";
import { describeRequest } from "./approvals";

describe("security filters", () => {
  it("keeps only known values and bounds the page", () => {
    expect(cleanSecurityFilters({ severity: "high", status: "new", page: "3" })).toEqual({ severity: "high", status: "new", page: 3 });
    expect(cleanSecurityFilters({ severity: "x", status: ["acknowledged"], page: "-4" })).toEqual({ severity: "", status: "acknowledged", page: 1 });
    expect(cleanSecurityFilters({ page: "99999999" }).page).toBe(10_000);
  });
});

describe("settings form", () => {
  const f = (o: Record<string, string>) => { const d = new FormData(); for (const [k, v] of Object.entries(o)) d.set(k, v); return d; };
  it("never turns on sign-out without automatic resets", () => {
    expect(settingsFromForm(f({ revoke_sessions: "yes" }))).toEqual({ notify_users: false, auto_reset: false, revoke_sessions: false });
    expect(settingsFromForm(f({ auto_reset: "yes", revoke_sessions: "yes", notify_users: "yes" }))).toEqual({ notify_users: true, auto_reset: true, revoke_sessions: true });
  });
});

describe("leak approvals", () => {
  const base = { id: 1, action_type: "password_reset", ticket_id: 2, ticket_text: "", requester_name: "Ada", target_name: "Jane", group_name: null, expires_at: "" };
  it("says why and what else will happen", () => {
    expect(describeRequest({ ...base, reason: "leak_alert" })).toContain("leaked-password alert");
    expect(describeRequest({ ...base, reason: "leak_alert" })).not.toContain("signed out");
    expect(describeRequest({ ...base, reason: "leak_alert", revoke_sessions: true })).toContain("signed out of all");
    expect(describeRequest(base)).toContain("Ada asks for a password reset");
  });
});
