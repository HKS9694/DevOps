"use client";
import { useState } from "react";
import { AWS_REGIONS, MAX_REGIONS } from "@/lib/watchdog";

/** AWS regions as a checklist, at most six. With none ticked we check our two default regions. */
export function RegionPicker({ selected }: { selected: string[] }) {
  const known = new Set(AWS_REGIONS.map((r) => r.code));
  const options = [...AWS_REGIONS, ...selected.filter((c) => !known.has(c)).map((c) => ({ code: c, label: c }))];
  const [chosen, setChosen] = useState<string[]>(selected);
  const full = chosen.length >= MAX_REGIONS;
  return (
    <fieldset>
      <legend className="text-sm font-medium">Regions to check</legend>
      <p id="regions-help" className="mt-1 text-xs text-slate-700">
        Tick up to {MAX_REGIONS}. If you tick none, we check {AWS_REGIONS.filter((r) => r.default).map((r) => r.code).join(" and ")}.{" "}
        <span aria-live="polite">{chosen.length} of {MAX_REGIONS} selected.</span>
      </p>
      <div className="mt-2 grid gap-x-4 sm:grid-cols-2" aria-describedby="regions-help">
        {options.map((r) => {
          const on = chosen.includes(r.code);
          return (
            <label key={r.code} className="flex min-h-11 items-center gap-2 text-sm">
              <input type="checkbox" name="regions" value={r.code} checked={on} disabled={!on && full}
                onChange={(e) => setChosen((cur) => (e.target.checked ? [...cur, r.code] : cur.filter((x) => x !== r.code)))} />
              <span>{r.label} <code className="text-xs text-slate-700">{r.code}</code></span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
