import { describe, expect, it } from "vitest";
import { cleanKeyFilters, keyNotice, parseDays } from "./keys";

describe("keys helpers", () => {
  it("drops filters the backend would refuse", () => {
    expect(cleanKeyFilters({ flag: "old", source: "aws_iam", page: "3" })).toEqual({ flag: "old", source: "aws_iam", page: 3 });
    expect(cleanKeyFilters({ flag: "<script>", source: "evil", page: "-5" })).toEqual({ flag: "", source: "", page: 1 });
  });
  it("accepts whole days from 7 to 730 only", () => {
    expect(parseDays("90")).toBe(90);
    for (const v of ["6", "731", "9.5", "x", "", null]) expect(parseDays(v)).toBeNull();
  });
  it("maps API statuses to notices", () => {
    expect([403, 404, 409, 422, 500].map(keyNotice)).toEqual(["forbidden", "forbidden", "conflict", "invalid", "failed"]);
  });
});
