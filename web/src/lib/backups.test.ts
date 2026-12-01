import { describe, expect, it } from "vitest";
import { backupNotice, cleanBackupFilters, parseHours, recoveryText } from "./backups";

describe("backups helpers", () => {
  it("keeps only known filters", () => {
    expect(cleanBackupFilters({ type: "rds", gaps: "1", page: "2" })).toEqual({ type: "rds", gaps: true, page: 2 });
    expect(cleanBackupFilters({ type: "<x>", gaps: "yes", page: "0" })).toEqual({ type: "", gaps: false, page: 1 });
  });
  it("accepts whole hours 1 to 168", () => {
    expect(parseHours("26")).toBe(26);
    for (const v of ["0", "169", "1.5", "x", null]) expect(parseHours(v)).toBeNull();
  });
  it("words the recovery estimate", () => {
    expect(recoveryText(null)).toBe("not available yet");
    expect(recoveryText(1500)).toBe("about 25 minutes");
    expect(recoveryText(23400)).toBe("about 6.5 hours");
  });
  it("maps statuses to notices", () => {
    expect([403, 404, 429, 422, 500].map(backupNotice)).toEqual(["forbidden", "forbidden", "too_soon", "invalid", "failed"]);
  });
});
