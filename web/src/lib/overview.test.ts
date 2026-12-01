import { describe, expect, it } from "vitest";
import { cleanOverviewFilters, fixNotice, scoreBand } from "./overview";

describe("overview filters", () => {
  it("keeps only known values, defaults to active findings and bounds the page", () => {
    expect(cleanOverviewFilters({ module: "cloud", severity: "high", status: "fixed", page: "3" }, ["cloud", "leaks"])).toEqual({ module: "cloud", severity: "high", status: "fixed", page: 3 });
    expect(cleanOverviewFilters({ module: "backups", severity: "x", status: "../admin", page: "-2" }, ["cloud"])).toEqual({ module: "", severity: "", status: "active", page: 1 });
    expect(cleanOverviewFilters({ module: ["leaks"], page: "99999999" }, ["leaks"])).toMatchObject({ module: "leaks", page: 10_000 });
  });
});

describe("helpers", () => {
  it("bands the score in plain words", () => {
    expect([100, 90, 89, 70, 69, 40, 39, 0].map(scoreBand)).toEqual(["Looking good", "Looking good", "Needs attention", "Needs attention", "Several problems", "Several problems", "Serious problems", "Serious problems"]);
  });
  it("turns backend refusals into short notice codes", () => {
    expect(fixNotice(409, "this person has no manager to approve a reset")).toBe("fix_no_manager");
    expect(fixNotice(409, "a password reset for this person is already waiting for approval")).toBe("fix_pending");
    expect(fixNotice(409, "there is no automatic fix")).toBe("fix_unavailable");
    expect(fixNotice(404, "")).toBe("forbidden");
    expect(fixNotice(500, "")).toBe("failed");
  });
});
