import { describe, expect, it } from "vitest";
import { describeRequest, needsConfirmation, type Pending } from "./approvals";

const base: Pending = { id: 1, action_type: "password_reset", ticket_id: 4, ticket_text: "x", requester_name: "Emma", target_name: "Emma", group_name: null, expires_at: "2026-12-01T00:00:00+00:00" };

describe("describeRequest", () => {
  it("states plainly what is being approved", () => {
    expect(describeRequest(base)).toMatch(/Emma asks for a password reset.*no password is shared/);
    expect(describeRequest({ ...base, action_type: "add_to_group", requester_name: "Ada", target_name: "Emma", group_name: "Finance" })).toBe("Ada asks to add Emma to the group Finance.");
    expect(describeRequest({ ...base, action_type: "remove_from_group", requester_name: "Ada", target_name: "Emma", group_name: "HR" })).toBe("Ada asks to remove Emma from the group HR.");
    expect(describeRequest({ ...base, action_type: "disable_account", requester_name: "Ada", target_name: "Emma" })).toMatch(/disable the account of Emma.*not be able to sign in/);
    expect(describeRequest({ ...base, action_type: "enable_account", requester_name: "Ada", target_name: "Emma" })).toBe("Ada asks to enable the account of Emma again.");
  });
  it("never claims more than it knows about an unfamiliar request type", () => {
    expect(describeRequest({ ...base, action_type: "something_new" })).toBe("Emma asks for an IT change (something_new).");
  });
  it("falls back gracefully when the group name is missing", () => {
    expect(describeRequest({ ...base, action_type: "add_to_group", group_name: null })).toContain("the group");
  });
});

describe("needsConfirmation", () => {
  it("only the lock-out action asks for an extra tick", () => {
    expect(needsConfirmation("disable_account")).toBe(true);
    for (const t of ["password_reset", "add_to_group", "remove_from_group", "enable_account"]) expect(needsConfirmation(t)).toBe(false);
  });
});
