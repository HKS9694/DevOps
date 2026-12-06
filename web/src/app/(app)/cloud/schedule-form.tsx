"use client";
import { useState } from "react";
import { saveSchedule } from "./actions";
import { KIND_LABEL, MAX_TIME_SLOTS, TIME_OPTIONS, WEEKDAYS, intervalOptions, type Kind, type Schedule } from "@/lib/schedule";

const field = "mt-1 min-h-11 w-full rounded border border-slate-500 bg-white px-3";
const FREQ = [["daily", "Every day"], ["weekly", "On chosen days of the week"], ["monthly", "Once a month"], ["interval", "Every few hours"]] as const;

/** One schedule as dropdowns. Only the controls that belong to the chosen frequency are shown; the server still checks everything. */
export function ScheduleForm({ kind, s, gap }: { kind: Kind; s: Schedule | undefined; gap: number }) {
  const [freq, setFreq] = useState<string>(s?.frequency ?? "daily");
  const rule = (s?.month_rule ?? "").split(":");
  const [monthType, setMonthType] = useState(rule[0] || "last");
  const id = (n: string) => `${kind}-${n}`;
  const slots = Array.from({ length: MAX_TIME_SLOTS }, (_, i) => s?.times[i] ?? (i === 0 && !s ? "03:00" : ""));
  const hours = intervalOptions(gap);
  const interval = s?.interval_hours && hours.includes(s.interval_hours) ? s.interval_hours : hours.includes(12) ? 12 : hours[0];
  return (
    <form action={saveSchedule} className="mt-3 grid gap-4 sm:grid-cols-2">
      <input type="hidden" name="kind" value={kind} />
      <div>
        <label htmlFor={id("frequency")} className="block text-sm font-medium">How often</label>
        <select id={id("frequency")} name="frequency" value={freq} onChange={(e) => setFreq(e.target.value)} className={field}>
          {FREQ.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
        </select>
      </div>

      {freq !== "interval" && (
        <fieldset>
          <legend className="text-sm font-medium">At (company time zone)</legend>
          <div className="mt-1 grid grid-cols-3 gap-2">
            {slots.map((v, i) => (
              <div key={i}>
                <label htmlFor={id(`time_${i + 1}`)} className="sr-only">Time {i + 1}{i > 0 ? " (optional)" : ""}</label>
                <select id={id(`time_${i + 1}`)} name={`time_${i + 1}`} defaultValue={v} className="min-h-11 w-full rounded border border-slate-500 bg-white px-2">
                  {i > 0 || s ? <option value="">-</option> : null}
                  {TIME_OPTIONS.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
            ))}
          </div>
          <p className="mt-1 text-xs text-slate-700">24-hour clock. Use the second and third box for more scans a day.</p>
        </fieldset>
      )}

      {freq === "weekly" && (
        <fieldset className="sm:col-span-2">
          <legend className="text-sm font-medium">On these days</legend>
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
            {WEEKDAYS.map((d, i) => (
              <label key={d} className="flex min-h-11 items-center gap-2"><input type="checkbox" name="weekdays" value={i} defaultChecked={s?.weekdays.includes(i) ?? false} /> {d}</label>
            ))}
          </div>
        </fieldset>
      )}

      {freq === "monthly" && (
        <>
          <div>
            <label htmlFor={id("month_type")} className="block text-sm font-medium">Which day</label>
            <select id={id("month_type")} name="month_type" value={monthType} onChange={(e) => setMonthType(e.target.value)} className={field}>
              <option value="date">A day of the month</option><option value="first">The first weekday of the month</option><option value="last">The last day of the month</option>
            </select>
          </div>
          {monthType === "date" && (
            <div>
              <label htmlFor={id("month_day")} className="block text-sm font-medium">Day of the month</label>
              <select id={id("month_day")} name="month_day" defaultValue={rule[0] === "date" ? rule[1] : "1"} className={field}>
                {Array.from({ length: 31 }, (_, i) => <option key={i + 1} value={i + 1}>{i + 1}</option>)}
              </select>
            </div>
          )}
          {monthType === "first" && (
            <div>
              <label htmlFor={id("month_weekday")} className="block text-sm font-medium">Weekday</label>
              <select id={id("month_weekday")} name="month_weekday" defaultValue={rule[0] === "first" ? rule[1] : "0"} className={field}>
                {WEEKDAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}
              </select>
            </div>
          )}
        </>
      )}

      {freq === "interval" && (
        <div>
          <label htmlFor={id("interval_hours")} className="block text-sm font-medium">Every</label>
          <select id={id("interval_hours")} name="interval_hours" defaultValue={String(interval)} className={field}>
            {hours.map((h) => <option key={h} value={h}>{h === 168 ? "7 days" : h % 24 === 0 ? `${h / 24} days` : `${h} hours`}</option>)}
          </select>
        </div>
      )}

      <div className="flex items-end sm:col-span-2">
        <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{s ? "Save changes" : "Create schedule"}<span className="sr-only"> for {KIND_LABEL[kind].toLowerCase()}</span></button>
      </div>
    </form>
  );
}
