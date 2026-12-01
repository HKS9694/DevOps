import { describe, expect, it } from "vitest";
import { agentNotice, cleanActionFilters, limit, ruleChoices, toolFromForm } from "./agents";

const form = (o: Record<string, string>) => { const f = new FormData(); for (const [k, v] of Object.entries(o)) f.append(k, v); return f; };

describe("agents helpers", () => {
  it("never offers plain allow for high or critical tools", () => {
    expect(ruleChoices("low")).toEqual(["allow", "approve", "block"]);
    expect(ruleChoices("high")).toEqual(["approve", "block"]);
    expect(ruleChoices("critical")).toEqual(["approve", "block"]);
  });
  it("parses limits", () => {
    expect(limit("")).toBeNull();
    expect(limit("5")).toBe(5);
    for (const v of ["0", "-1", "1.5", "x", "100001"]) expect(limit(v)).toBe("bad");
  });
  it("builds a tool rule or says what is wrong", () => {
    expect(toolFromForm(form({ name: "delete_user", risk: "critical", rule: "block", per_hour: "", per_day: "", description: " Deletes " }))).toEqual({
      name: "delete_user", body: { risk: "critical", rule: "block", per_hour: null, per_day: null, description: "Deletes" } });
    expect(toolFromForm(form({ name: "Delete_User", risk: "low", rule: "allow" }))).toEqual({ error: "bad_name" });
    expect(toolFromForm(form({ name: "pay", risk: "high", rule: "allow" }))).toEqual({ error: "bad_rule" });
    expect(toolFromForm(form({ name: "pay", risk: "low", rule: "allow", per_hour: "0" }))).toEqual({ error: "bad_limit" });
  });
  it("keeps only known filters", () => {
    expect(cleanActionFilters({ decision: "deny", agent: "3", page: "2" })).toEqual({ decision: "deny", agent: "3", page: 2 });
    expect(cleanActionFilters({ decision: "<x>", agent: "../1", page: "-1" })).toEqual({ decision: "", agent: "", page: 1 });
  });
  it("maps statuses to notices", () => {
    expect(agentNotice(409, "an agent with that name already exists")).toBe("duplicate");
    expect(agentNotice(409, "limit reached")).toBe("limit");
    expect(agentNotice(422, "the approver must be a person in this company")).toBe("bad_approver");
    expect([422, 403, 404, 500].map((s) => agentNotice(s, ""))).toEqual(["invalid", "forbidden", "forbidden", "failed"]);
  });
});
