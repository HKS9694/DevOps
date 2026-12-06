import { describe, expect, it } from "vitest";
import { describeSchedule, formatInZone, parseTimes, runReason, scheduleBody, zoneChoices } from "./schedule";

function form(entries: [string, string][]): FormData {
  const f = new FormData();
  for (const [k, v] of entries) f.append(k, v);
  return f;
}

describe("parseTimes", () => {
  it("accepts commas and spaces, sorts and de-duplicates", () => {
    expect(parseTimes("15:00, 03:00 03:00")).toEqual(["03:00", "15:00"]);
  });
  it.each(["", "3:00", "24:00", "03:60", "a", "00:00 01:00 02:00 03:00 04:00 05:00 06:00"])("rejects %j", (v) => expect(parseTimes(v)).toBeNull());
});

describe("scheduleBody", () => {
  it("builds each kind of schedule", () => {
    expect(scheduleBody(form([["frequency", "daily"], ["times", "15:00 03:00"]]), 6)).toEqual({ body: { frequency: "daily", times: ["03:00", "15:00"] } });
    expect(scheduleBody(form([["frequency", "weekly"], ["times", "09:00"], ["weekdays", "3"], ["weekdays", "0"]]), 6)).toEqual({ body: { frequency: "weekly", times: ["09:00"], weekdays: [0, 3] } });
    expect(scheduleBody(form([["frequency", "monthly"], ["times", "09:00"], ["month_type", "date"], ["month_day", "31"]]), 6)).toEqual({ body: { frequency: "monthly", times: ["09:00"], month_rule: "date:31" } });
    expect(scheduleBody(form([["frequency", "monthly"], ["times", "09:00"], ["month_type", "first"], ["month_weekday", "0"]]), 6)).toEqual({ body: { frequency: "monthly", times: ["09:00"], month_rule: "first:0" } });
    expect(scheduleBody(form([["frequency", "monthly"], ["times", "23:30"], ["month_type", "last"]]), 6)).toEqual({ body: { frequency: "monthly", times: ["23:30"], month_rule: "last" } });
    expect(scheduleBody(form([["frequency", "interval"], ["interval_hours", "12"]]), 6)).toEqual({ body: { frequency: "interval", interval_hours: 12 } });
  });
  it("refuses mistakes with a notice code, before calling the backend", () => {
    const err = (e: [string, string][], gap = 6) => scheduleBody(form(e), gap);
    expect(err([["frequency", "hourly"]])).toEqual({ error: "bad_schedule" });
    expect(err([["frequency", "daily"], ["times", "nope"]])).toEqual({ error: "bad_times" });
    expect(err([["frequency", "daily"], ["times", "03:00 04:00"]])).toEqual({ error: "too_frequent" });
    expect(err([["frequency", "daily"], ["times", "00:00 12:00 20:00"]])).toEqual({ error: "too_frequent" });    // the wrap to the next day counts
    expect(err([["frequency", "weekly"], ["times", "09:00"]])).toEqual({ error: "bad_weekdays" });
    expect(err([["frequency", "weekly"], ["times", "09:00"], ["weekdays", "9"]])).toEqual({ error: "bad_weekdays" });
    expect(err([["frequency", "monthly"], ["times", "09:00"], ["month_type", "date"], ["month_day", "40"]])).toEqual({ error: "bad_schedule" });
    expect(err([["frequency", "interval"], ["interval_hours", "2"]])).toEqual({ error: "too_frequent" });
    expect(err([["frequency", "interval"], ["interval_hours", "x"]])).toEqual({ error: "bad_interval" });
    expect(err([["frequency", "daily"], ["times", "03:00 05:00"]], 1)).toHaveProperty("body");                    // a smaller gap allows it
  });
});

describe("wording", () => {
  it("describes schedules in plain sentences", () => {
    expect(describeSchedule({ frequency: "daily", times: ["03:00", "15:00"], weekdays: [], month_rule: "", interval_hours: null })).toBe("Every day at 03:00, 15:00");
    expect(describeSchedule({ frequency: "weekly", times: ["09:00"], weekdays: [0, 3], month_rule: "", interval_hours: null })).toBe("Every Monday and Thursday at 09:00");
    expect(describeSchedule({ frequency: "monthly", times: ["09:00"], weekdays: [], month_rule: "date:31", interval_hours: null })).toContain("the last day in shorter months");
    expect(describeSchedule({ frequency: "monthly", times: ["09:00"], weekdays: [], month_rule: "first:0", interval_hours: null })).toBe("On the first Monday of each month at 09:00");
    expect(describeSchedule({ frequency: "interval", times: [], weekdays: [], month_rule: "", interval_hours: 12 })).toBe("Every 12 hours");
  });
  it("shows times in the company zone and survives a bad zone or date", () => {
    expect(formatInZone("2026-06-01T21:30:00+00:00", "Asia/Kolkata")).toContain("03:00");
    expect(formatInZone("2026-06-01T21:30:00+00:00", "Not/AZone")).toBe("–");
    expect(formatInZone("garbage", "UTC")).toBe("–");
    expect(formatInZone(null, "UTC")).toBe("–");
  });
  it("explains reason codes without echoing unknown text", () => {
    expect(runReason("already_running")).toContain("another scan");
    expect(runReason("security:timeout")).toContain("timeout");
    expect(runReason("<script>")).toBe("the scan could not be completed");
    expect(runReason(null)).toBe("");
  });
  it("always offers the current zone, UTC and the names people look for, whatever the browser lists", () => {
    const z = zoneChoices("Mars/Base");
    expect(z).toContain("UTC");
    expect(z).toContain("Mars/Base");
    for (const name of ["Asia/Kolkata", "Europe/London", "America/New_York", "Australia/Sydney"]) expect(z, name).toContain(name);
    expect(new Set(z).size).toBe(z.length);
  });
});

import { TIME_OPTIONS, intervalOptions, timesFromSlots } from "./schedule";

describe("time dropdowns", () => {
  it("offers 48 half-hour times from 00:00 to 23:30", () => {
    expect(TIME_OPTIONS).toHaveLength(48);
    expect(TIME_OPTIONS[0]).toBe("00:00");
    expect(TIME_OPTIONS[47]).toBe("23:30");
    expect(TIME_OPTIONS).toContain("03:00");
  });
  it("turns the slots into sorted unique times and ignores empty ones", () => {
    expect(timesFromSlots(["15:00", "", "03:00"])).toEqual(["03:00", "15:00"]);
    expect(timesFromSlots(["03:00", "03:00", ""])).toEqual(["03:00"]);
    expect(timesFromSlots(["", "", ""])).toBeNull();
    expect(timesFromSlots(["25:00"])).toBeNull();
    expect(timesFromSlots(["03:00", "04:00", "05:00", "06:00"])).toBeNull();
  });
  it("only offers intervals at or above the minimum gap", () => {
    expect(intervalOptions(6)).toEqual([6, 8, 12, 24, 48, 72, 168]);
    expect(intervalOptions(0)).toEqual([3, 4, 6, 8, 12, 24, 48, 72, 168]);
  });
  it("the form body uses the dropdown slots", () => {
    const f = new FormData();
    f.set("frequency", "daily"); f.set("time_1", "15:00"); f.set("time_2", ""); f.set("time_3", "03:00");
    expect(scheduleBody(f, 6)).toEqual({ body: { frequency: "daily", times: ["03:00", "15:00"] } });
    const g = new FormData();
    g.set("frequency", "daily"); g.set("time_1", ""); g.set("time_2", ""); g.set("time_3", "");
    expect(scheduleBody(g, 6)).toEqual({ error: "bad_times" });
  });
});
