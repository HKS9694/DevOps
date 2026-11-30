import { describe, expect, it } from "vitest";
import { ACTION_LABEL, CATEGORY_LABEL, STATUS_LABEL, cleanFilters, eventLabel, excerpt, formatDate } from "./labels";

describe("cleanFilters", () => {
  it("keeps known values", () => {
    expect(cleanFilters({ status: "open", category: "software", q: " excel ", page: "3" })).toEqual({ status: "open", category: "software", q: "excel", page: 3 });
  });
  it("drops anything unknown so a hand-edited URL cannot cause a backend 422", () => {
    expect(cleanFilters({ status: "bogus", category: "'; drop table", q: "x".repeat(300), page: "-4" })).toEqual({ status: "", category: "", q: "x".repeat(100), page: 1 });
    expect(cleanFilters({ page: "abc" }).page).toBe(1);
    expect(cleanFilters({ page: "99999999" }).page).toBe(10_000);
  });
  it("takes the first value of repeated parameters", () => {
    expect(cleanFilters({ status: ["resolved", "open"] }).status).toBe("resolved");
  });
});

describe("display helpers", () => {
  it("excerpt collapses whitespace and truncates with an ellipsis", () => {
    expect(excerpt("a   b\n\nc")).toBe("a b c");
    const long = excerpt("word ".repeat(40), 20);
    expect(long.length).toBeLessThanOrEqual(20);
    expect(long.endsWith("…")).toBe(true);
  });
  it("formatDate is explicit about the zone and tolerant of bad input", () => {
    expect(formatDate("2026-11-30T09:05:00+00:00")).toBe("30 Nov 2026, 09:05 UTC");
    expect(formatDate(null)).toBe("–");
    expect(formatDate("garbage")).toBe("–");
  });
  it("labels every status, category and action the backend can produce", () => {
    for (const s of ["open", "waiting_approval", "escalated", "resolved"]) expect(STATUS_LABEL[s]).toBeTruthy();
    for (const c of ["password_reset", "access_request", "hardware", "software", "other", "account_admin"]) expect(CATEGORY_LABEL[c]).toBeTruthy();
    for (const a of ["password_reset", "add_to_group", "remove_from_group", "disable_account", "enable_account"]) expect(ACTION_LABEL[a]).toBeTruthy();
  });
  it("humanises known audit events and shows unknown ones as they are", () => {
    expect(eventLabel("action.executed")).toBe("Change applied");
    expect(eventLabel("something.new")).toBe("something.new");
  });
});
