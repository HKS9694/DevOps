import Link from "next/link";
import { AutoSubmitSelect } from "@/components/auto-submit-select";
import { AwsPanel } from "./aws-panel";
import { AzurePanel } from "./azure-panel";
import { SchedulePanel } from "./schedule-panel";
import type { Connection } from "@/lib/watchdog";
import type { AzureConnection } from "@/lib/azure";
import type { ScheduleList, ScheduleRun } from "@/lib/schedule";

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

export function SetupTab({ conn, azure, cloud, sched, runs, anyConnected }: { conn: Connection; azure: AzureConnection; cloud: "aws" | "azure"; sched: ScheduleList | null; runs: ScheduleRun[]; anyConnected: boolean }) {
  const awsSet = !!conn.status;
  const azureSet = azure.status !== undefined;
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

      <section id="connection" aria-labelledby="connection-h" className="scroll-mt-4">
        <h2 id="connection-h" className="text-xl font-semibold">Connection</h2>
        <form method="get" action="/cloud" className="mt-3 flex flex-wrap items-end gap-3">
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
      </section>

      {sched && <SchedulePanel data={sched} runs={runs} connected={anyConnected} />}
    </div>
  );
}
