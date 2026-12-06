import Link from "next/link";
import { AutoSubmitSelect } from "@/components/auto-submit-select";
import { AwsPanel } from "./aws-panel";
import { AzurePanel } from "./azure-panel";
import { Panel } from "./accordion";
import { SchedulePanel } from "./schedule-panel";
import type { Connection } from "@/lib/watchdog";
import type { AzureConnection } from "@/lib/azure";
import { KIND_LABEL, describeSchedule, type Kind, type ScheduleList, type ScheduleRun } from "@/lib/schedule";

/** Notice codes that come from the schedule forms: after one of these the schedule panel is open. */
const SCHEDULE_NOTICES = new Set(["schedule_saved", "schedule_paused", "schedule_resumed", "timezone_saved", "bad_times", "bad_weekdays", "bad_interval", "too_frequent", "bad_schedule"]);

/** Short status words for the cloud cards (the full sentence is shown in the connection panel below). */
const SHORT: Record<string, string> = { pending: "Not checked yet", connected: "Connected", rejected: "Rejected: allows more than reading", error: "Could not check" };

function Cloud({ name, state, tone, href }: { name: string; state: string; tone: "ok" | "todo" | "off"; href?: string }) {
  const style = tone === "ok" ? "border-green-400 bg-green-50" : tone === "todo" ? "border-slate-300 bg-white" : "border-slate-200 bg-slate-50 text-slate-600";
  return (
    <li className={`rounded border p-4 ${style}`}>
      <p className="font-semibold">{name}</p>
      <p className="mt-1 text-sm">{state}</p>
      {href && <Link href={href} className="mt-2 inline-flex min-h-11 items-center text-sm font-medium underline">{tone === "ok" ? "Manage" : "Set up"}<span className="sr-only"> {name}</span></Link>}
    </li>
  );
}

export function SetupTab({ conn, azure, cloud, cloudAsked, sched, runs, anyConnected, notice, openParam }: { conn: Connection; azure: AzureConnection; cloud: "aws" | "azure"; cloudAsked: boolean; sched: ScheduleList | null; runs: ScheduleRun[]; anyConnected: boolean; notice: string; openParam: string }) {
  const awsSet = !!conn.status;
  const azureSet = azure.status !== undefined;
  const scheduleNotice = SCHEDULE_NOTICES.has(notice);
  // Which panels start open (decided here, so it also works after a save and without scripts).
  const connectionOpen = !anyConnected || cloudAsked || openParam.includes("connection") || (notice !== "" && !scheduleNotice);
  const scheduleOpen = scheduleNotice || openParam.includes("schedule");
  const connectionSummary = `AWS: ${awsSet ? SHORT[conn.status!] ?? conn.status! : "Not connected"} · Azure: ${azureSet ? SHORT[azure.status!] ?? azure.status! : "Not connected"}`;
  const by = Object.fromEntries((sched?.schedules ?? []).map((x) => [x.kind, x]));
  const scheduleSummary = sched
    ? (["security", "cost"] as Kind[]).map((k) => `${KIND_LABEL[k].replace(" checks", "")}: ${by[k] ? `${describeSchedule(by[k]).replace(/^Every day at/, "every day at").replace(/^Every /, "every ")}${by[k].enabled ? "" : " (paused)"}` : "none"}`).join(" · ")
    : "Not available";
  return (
    <div className="mt-6 max-w-4xl space-y-10">
      <section aria-labelledby="clouds-h">
        <h2 id="clouds-h" className="text-xl font-semibold">Your clouds</h2>
        <p className="mt-1 text-sm text-slate-700">Connect the accounts you want us to look at. We only read; we never change anything.</p>
        <ul className="mt-3 grid gap-3 sm:grid-cols-3">
          <Cloud name="AWS" state={awsSet ? SHORT[conn.status!] ?? conn.status! : "Not connected"} tone={conn.status === "connected" ? "ok" : "todo"} href="/cloud?tab=setup&cloud=aws#connection" />
          <Cloud name="Microsoft Azure" state={azureSet ? SHORT[azure.status!] ?? azure.status! : "Not connected"} tone={azure.status === "connected" ? "ok" : "todo"} href="/cloud?tab=setup&cloud=azure#connection" />
          <Cloud name="Google Cloud" state="Planned, not available yet." tone="off" />
        </ul>
      </section>

      <Panel id="connection" title="Connection" summary={connectionSummary} open={connectionOpen}>
        <form method="get" action="/cloud" className="flex flex-wrap items-end gap-3">
          <input type="hidden" name="tab" value="setup" />
          <div>
            <label htmlFor="cloud" className="block text-sm font-medium">Cloud provider</label>
            <AutoSubmitSelect id="cloud" name="cloud" label="Cloud provider" defaultValue={cloud} className="mt-1 min-h-11 min-w-56 rounded border border-slate-500 bg-white px-3">
              <option value="aws">AWS</option><option value="azure">Microsoft Azure</option>
            </AutoSubmitSelect>
          </div>
          <noscript><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium">Show</button></noscript>
        </form>
        <div className="mt-4">{cloud === "azure" ? <AzurePanel azure={azure} /> : <AwsPanel conn={conn} />}</div>
      </Panel>

      {sched && <Panel id="schedule" title="Scan schedule" summary={scheduleSummary} open={scheduleOpen}><SchedulePanel data={sched} runs={runs} connected={anyConnected} /></Panel>}
    </div>
  );
}
