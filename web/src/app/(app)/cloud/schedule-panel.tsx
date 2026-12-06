import { pauseSchedule, resumeSchedule, saveTimezone } from "./actions";
import { ScheduleForm } from "./schedule-form";
import { KIND_LABEL, RUN_TEXT, describeSchedule, formatInZone, runReason, zoneChoices, type Kind, type Schedule, type ScheduleList, type ScheduleRun } from "@/lib/schedule";

export function SchedulePanel({ data, runs, connected }: { data: ScheduleList; runs: ScheduleRun[]; connected: boolean }) {
  const by = Object.fromEntries(data.schedules.map((s) => [s.kind, s])) as Partial<Record<Kind, Schedule>>;
  return (
    <section id="schedule" aria-labelledby="schedule-h" className="scroll-mt-4">
      <h2 id="schedule-h" className="text-xl font-semibold">Scan schedule</h2>
      <p className="mt-1 max-w-3xl text-sm text-slate-800">
        Choose when scans run. Security checks and cost checks have their own schedules. A scan only looks at your account; it never changes anything.{" "}
        {data.min_gap_hours > 0 && <>Two scans of one kind must be at least {data.min_gap_hours} hours apart. </>}If a scan is already running, the next one waits or is skipped, and you can see that below.
      </p>
      {!connected && <p className="mt-2 max-w-3xl rounded border border-amber-400 bg-amber-50 px-3 py-2 text-sm text-amber-950">Scheduled scans only run once a cloud above is connected and confirmed. You can set the schedule now.</p>}
      <form action={saveTimezone} className="mt-3 flex max-w-3xl flex-wrap items-end gap-3 rounded border border-slate-300 bg-white p-4">
        <div>
          <label htmlFor="timezone" className="block text-sm font-medium">Your company’s time zone</label>
          <select id="timezone" name="timezone" defaultValue={data.timezone} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            {zoneChoices(data.timezone).map((z) => <option key={z} value={z}>{z}</option>)}
          </select>
        </div>
        <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Save time zone</button>
        <p className="w-full text-xs text-slate-700">Schedule times are read in this zone, and summer-time changes keep the clock time you chose.</p>
      </form>
      {(["security", "cost"] as Kind[]).map((kind) => {
        const s = by[kind];
        return (
          <div key={kind} className="mt-4 max-w-3xl rounded border border-slate-300 bg-white p-4">
            <h3 className="font-semibold">{KIND_LABEL[kind]}</h3>
            {s ? (
              <>
                <p className="mt-1 text-sm">{describeSchedule(s)}. About {s.runs_per_month} scan{s.runs_per_month === 1 ? "" : "s"} a month.</p>
                <p className="text-sm text-slate-800">
                  {s.enabled ? <>Next run: {formatInZone(s.next_run_at, data.timezone)} ({data.timezone})</> : <>Paused</>}
                  {s.last_run_at && <> · last started {formatInZone(s.last_run_at, data.timezone)}</>}
                </p>
                {s.cost_note && <p className="text-sm text-slate-800">{s.cost_note}</p>}
                <form action={s.enabled ? pauseSchedule : resumeSchedule} className="mt-2">
                  <input type="hidden" name="kind" value={kind} />
                  <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">{s.enabled ? "Pause" : "Resume"}<span className="sr-only"> {KIND_LABEL[kind].toLowerCase()} schedule</span></button>
                </form>
              </>
            ) : <p className="mt-1 text-sm">No schedule yet. Scans of this kind only run when you choose “Scan now”.</p>}
            <ScheduleForm kind={kind} s={s} gap={data.min_gap_hours} />
          </div>
        );
      })}
      <h3 className="mt-6 font-semibold">Recent scheduled runs</h3>
      {runs.length === 0 ? <p role="status" className="mt-1 text-sm">No scheduled runs yet.</p> : (
        <table className="mt-1 w-full max-w-3xl text-left text-sm">
          <caption className="sr-only">Recent scheduled runs</caption>
          <thead><tr><th scope="col" className="py-1 pr-3">When ({data.timezone})</th><th scope="col" className="pr-3">Scan</th><th scope="col">Result</th></tr></thead>
          <tbody>
            {runs.map((r, i) => (
              <tr key={`${r.at}-${i}`} className="border-t border-slate-200">
                <td className="py-1 pr-3">{formatInZone(r.at, data.timezone)}</td>
                <td className="pr-3">{KIND_LABEL[r.kind]}</td>
                <td>{RUN_TEXT[r.status] ?? r.status}{r.reason ? `: ${runReason(r.reason)}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
