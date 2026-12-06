import type { Metadata } from "next";
import Link from "next/link";
import { AutoCheck } from "@/components/cloud-auto-check";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { KIND_LABEL, RUN_TEXT, WEEKDAYS, describeSchedule, formatInZone, runReason, zoneChoices, type Kind, type Schedule, type ScheduleList, type ScheduleRun } from "@/lib/schedule";
import { SEVERITY_LABEL } from "@/lib/security";
import { GUID, azureCliSteps, azureReasonText, type AzureConnection } from "@/lib/azure";
import { CONN_LABEL, PROVIDER_LABEL, cleanCloudFilters, money, reasonText, savingsLine, type Connection, type Finding, type Scan, type Summary } from "@/lib/watchdog";
import { acknowledgeFinding, disconnect, disconnectAzure, pauseSchedule, resumeSchedule, saveAzure, saveConnection, saveSchedule, saveTimezone, scanNow, verifyAzure, verifyRole } from "./actions";

export const metadata: Metadata = { title: { absolute: "Cloud Watchdog · EsySecure Watch" } };
const PAGE = 20;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  saved: { text: "Saved. Now choose “Launch stack in AWS” (step 2). We will find the role by ourselves once it exists.", error: false },
  verified: { text: "Role checked. See the result below.", error: false },
  scan_queued: { text: "Scan started. It can take a few minutes; refresh this page to see the result.", error: false },
  disconnected: { text: "Disconnected. Remember to delete the role in your AWS account too.", error: false },
  acknowledged: { text: "Marked as acknowledged.", error: false },
  schedule_saved: { text: "Schedule saved. The next run time is shown below.", error: false },
  schedule_paused: { text: "Schedule paused. Scans of that kind will not run on a schedule until you resume it.", error: false },
  schedule_resumed: { text: "Schedule resumed.", error: false },
  timezone_saved: { text: "Time zone saved. Your schedules keep the same clock times in the new zone.", error: false },
  bad_times: { text: "Enter between one and six times such as 03:00 or 15:30, on the 24-hour clock.", error: true },
  bad_weekdays: { text: "Choose at least one day of the week.", error: true },
  bad_interval: { text: "Enter a whole number of hours, up to 744.", error: true },
  too_frequent: { text: "Scans of one kind must be further apart than the minimum gap shown in the schedule section.", error: true },
  bad_schedule: { text: "That schedule could not be saved. Check the values and try again.", error: true },
  az_saved: { text: "Saved. Now give the app the read-only roles with the steps below, then choose “Check access now”.", error: false },
  az_verified: { text: "Access checked. See the result below.", error: false },
  az_disconnected: { text: "Disconnected. Remember to delete the app registration in your Azure directory too.", error: false },
  az_bad_directory: { text: "Enter your Microsoft Entra directory (tenant) id: a GUID, or your domain such as contoso.onmicrosoft.com.", error: true },
  az_bad_client: { text: "Enter the application (client) id of your app registration: a GUID.", error: true },
  az_bad_subscriptions: { text: "Enter between one and five Azure subscription ids (GUIDs), separated by commas.", error: true },
  az_no_secret: { text: "Enter the client secret of your app registration. It is stored encrypted and never shown again.", error: true },
  az_bad_secret: { text: "That client secret is too long. Check that you copied the secret value.", error: true },
  az_bad_input: { text: "That connection could not be saved. Check the ids and the client secret.", error: true },
  bad_input: { text: "Enter your 12-digit AWS account number. If you typed a role ARN under Advanced, check that it is a role in that account.", error: true },
  bad_regions: { text: "Enter up to six AWS regions such as ap-south-1, separated by commas.", error: true },
  wait: { text: "Please wait a moment before checking again.", error: true },
  too_soon: { text: "A scan ran recently. Please try again later.", error: true },
  busy: { text: "A scan is already running.", error: true },
  unavailable: { text: "This service is not available right now. Please try again later.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};
const SEV_STYLE: Record<string, string> = {
  high: "bg-red-100 text-red-950 border-red-300",
  medium: "bg-amber-100 text-amber-950 border-amber-400",
  low: "bg-slate-100 text-slate-900 border-slate-300",
};

export default async function CloudPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCloud) return <NoPermission what="Cloud Watchdog is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  const f = cleanCloudFilters(sp);

  let conn: Connection;
  try {
    conn = (await api<Connection>("/security/aws", { returnTo: "/cloud" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="Cloud Watchdog is not switched on for your company. Ask your IT provider to enable it." />;
    throw e;
  }

  const tab = (Array.isArray(sp.cloud) ? sp.cloud[0] : sp.cloud) === "azure" ? "azure" : "aws";
  let azure: AzureConnection = { connected: false };
  try {
    azure = (await api<AzureConnection>("/security/cloud/azure", { returnTo: "/cloud" })).data;
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
  }
  const azureSet = azure.status !== undefined;

  let scans: Scan[] = [], findings: Finding[] = [], total = 0, summary: Summary | null = null;
  if ((conn.connected !== undefined && conn.status) || azureSet) {
    scans = (await api<Scan[]>("/security/aws/scans", { returnTo: "/cloud" })).data;
    summary = (await api<Summary>("/security/aws/summary", { returnTo: "/cloud" })).data;
    const res = await api<Finding[]>("/security/aws/findings", { returnTo: "/cloud", query: { provider: f.provider || undefined, category: f.category, severity: f.severity, limit: PAGE, offset: (f.page - 1) * PAGE } });
    findings = res.data;
    total = Number(res.headers.get("X-Total-Count") ?? findings.length);
  }
  const anyConnected = conn.status === "connected" || (azureSet && azure.status === "connected");
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.provider) p.set("provider", f.provider);
    if (f.category) p.set("category", f.category);
    if (f.severity) p.set("severity", f.severity);
    if (page > 1) p.set("page", String(page));
    const s = p.toString();
    return s ? `/cloud?${s}` : "/cloud";
  };
  const lastPage = Math.max(1, Math.ceil(total / PAGE));
  let sched: ScheduleList | null = null, runs: ScheduleRun[] = [];
  try {
    sched = (await api<ScheduleList>("/security/cloud/schedules", { returnTo: "/cloud" })).data;
    runs = (await api<ScheduleRun[]>("/security/cloud/schedules-runs", { returnTo: "/cloud", query: { limit: 10 } })).data;
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
  }
  const c = conn.status ? conn : null;

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Cloud Watchdog</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        Looks at the configuration and costs of your AWS account and your Azure subscriptions through read-only access and explains problems in plain language, with steps to fix them.
        It never changes anything in your accounts. Results are advisory, from automated checks, and are not a guarantee or a certification.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Connection</h2>
      <nav aria-label="Cloud provider" className="mt-2 flex gap-2">
        {([["aws", "AWS", conn.status === "connected"], ["azure", "Azure", azureSet && azure.status === "connected"]] as const).map(([id, label, ok]) => (
          <Link key={id} href={`/cloud?cloud=${id}`} aria-current={tab === id ? "page" : undefined}
            className={`min-h-11 inline-flex items-center rounded border px-4 font-medium ${tab === id ? "border-slate-900 bg-slate-900 text-white" : "border-slate-700 hover:bg-slate-100"}`}>
            {label}{ok ? <span className="sr-only"> (connected)</span> : null}
          </Link>
        ))}
      </nav>
      {tab === "azure" && <AzureSection azure={azure} />}
      {tab === "aws" && (<>
      {conn.available === false ? (
        <p className="mt-2 max-w-3xl rounded border border-slate-300 bg-white p-4">Connecting AWS is not available yet on this service. Please contact your IT provider or support.</p>
      ) : (<>
      <form action={saveConnection} className="mt-2 max-w-3xl rounded border border-slate-300 bg-white p-4">
        <h3 className="font-semibold">1. Your AWS account</h3>
        <div className="mt-2 grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="account_id" className="block text-sm font-medium">AWS account number</label>
            <input id="account_id" name="account_id" required inputMode="numeric" maxLength={12} defaultValue={c?.account_id ?? ""} className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
          </div>
          <div className="flex items-end">
            <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{c ? "Update connection" : "Save connection"}</button>
          </div>
        </div>
        <details className="mt-3 text-sm">
          <summary className="min-h-11 cursor-pointer py-2 font-medium">Advanced</summary>
          <div className="mt-1 grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="regions" className="block font-medium">Regions to check (optional)</label>
              <input id="regions" name="regions" defaultValue={c?.regions.join(", ") ?? ""} placeholder="ap-south-1, us-east-1" className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="role_arn" className="block font-medium">Role ARN (only if you named the role yourself)</label>
              <input id="role_arn" name="role_arn" maxLength={600} defaultValue={c?.role_arn ?? ""} placeholder={`arn:aws:iam::123456789012:role/${c?.role_name ?? conn.role_name ?? "EsySecureWatch-ReadOnly"}`} className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
              <p className="mt-1 text-slate-700">Leave this empty: we work it out from your account number.</p>
            </div>
          </div>
        </details>
      </form>

      {c && (
        <div className="mt-4 max-w-3xl rounded border border-slate-300 bg-white p-4">
          <h3 className="font-semibold">2. Create the read-only role in AWS</h3>
          {c.launch_url ? (
            <>
              <p className="mt-2 text-sm">One click opens your AWS console with everything filled in. Tick the box that says it creates an IAM role, then choose <strong>Create stack</strong>.</p>
              <p className="mt-3"><a href={c.launch_url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Launch stack in AWS<span className="sr-only"> (opens in a new tab)</span></a></p>
            </>
          ) : (
            <p className="mt-2 text-sm">Download the template below and create a stack from it in your AWS console (see “Other ways to create the role”).</p>
          )}
          <details className="mt-3 text-sm">
            <summary className="min-h-11 cursor-pointer py-2 font-medium">Other ways to create the role</summary>
            <ol className="mt-1 list-decimal space-y-1 pl-5">
              <li><a href="/cloud/template" className="underline">Download the CloudFormation template</a> and create a stack from it in your AWS console (or use the Terraform file from the documentation).</li>
              <li>When asked, enter these values:</li>
            </ol>
            <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
              <dt className="font-medium">TrustedAccountId</dt><dd><code>{c.trust_account_id ?? "not configured"}</code></dd>
              <dt className="font-medium">ExternalId</dt><dd><code className="break-all">{c.external_id}</code></dd>
              <dt className="font-medium">RoleName</dt><dd><code>{c.role_name}</code></dd>
            </dl>
            <p className="mt-2">The external id is unique to your company and stays the same if you disconnect and connect again. It stops anyone else from using our service to reach your account.</p>
          </details>

          <h3 className="mt-5 font-semibold">3. We look for it</h3>
          <p className="mt-2 flex flex-wrap items-center gap-3">
            <span className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-sm">{CONN_LABEL[c.status]}</span>
            {c.last_checked_at && <span className="text-sm text-slate-700">checked {formatDate(c.last_checked_at)}</span>}
          </p>
          {c.reasons.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
              {c.reasons.map((r) => <li key={r}>{reasonText(r)}</li>)}
            </ul>
          )}
          {c.status === "connected" ? (
            <p className="mt-2 text-sm">Connected. Standard scans are switched on (see Schedule below); you can change them. </p>
          ) : c.status !== "rejected" && <AutoCheck />}
          <div className="mt-3 flex flex-wrap gap-3">
            <form action={verifyRole}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Check role now</button></form>
            {c.status === "connected" && <form action={scanNow}><button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Scan now</button></form>}
            <form action={disconnect}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Disconnect</button></form>
          </div>
        </div>
      )}
      </>)}
      </>)}

      {sched && <ScheduleSection data={sched} runs={runs} connected={anyConnected} />}

      {summary && (
        <>
          <h2 className="mt-8 text-lg font-semibold">Summary</h2>
          <dl className="mt-2 grid max-w-3xl gap-3 sm:grid-cols-4">
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Advisory score</dt><dd className="text-2xl font-semibold">{summary.advisory_score}<span className="text-sm font-normal"> / 100</span></dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">High / medium / low</dt><dd className="text-2xl font-semibold">{summary.open_security.high} / {summary.open_security.medium} / {summary.open_security.low}</dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Cost items</dt><dd className="text-2xl font-semibold">{summary.open_cost}</dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Possible monthly saving</dt><dd className="text-2xl font-semibold">{savingsLine(summary.savings_by_currency)}</dd></div>
          </dl>
          <p className="mt-2 max-w-3xl text-sm text-slate-700">
            {summary.note} AWS savings are rough estimates from list prices; Azure savings are Azure Advisor’s own figures. Amounts in different currencies are shown separately and never added together.
          </p>
          {scans[0] && (
            <p className="mt-2 text-sm">
              Last scan: {scans[0].status === "done" ? "finished" : scans[0].status} {formatDate(scans[0].finished_at ?? scans[0].started_at)}
              {scans[0].reason && scans[0].status === "done" && <span> (partial: {scans[0].reason.split(",").map(reasonText).join(" ")})</span>}
              {scans[0].reason && scans[0].status === "failed" && <span> ({scans[0].reason.split(",").map(reasonText).join(" ")})</span>}
            </p>
          )}

          <h2 className="mt-8 text-lg font-semibold">Findings</h2>
          <form method="get" action="/cloud" role="search" aria-label="Filter findings" className="mt-2 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor="provider" className="block text-sm font-medium">Cloud</label>
              <select id="provider" name="provider" defaultValue={f.provider} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
                <option value="">All</option><option value="aws">AWS</option><option value="azure">Azure</option>
              </select>
            </div>
            <div>
              <label htmlFor="category" className="block text-sm font-medium">Type</label>
              <select id="category" name="category" defaultValue={f.category} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
                <option value="">All</option><option value="security">Security</option><option value="cost">Cost</option>
              </select>
            </div>
            <div>
              <label htmlFor="severity" className="block text-sm font-medium">Severity</label>
              <select id="severity" name="severity" defaultValue={f.severity} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
                <option value="">Any</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
              </select>
            </div>
            <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Filter</button>
          </form>
          {findings.length === 0 ? (
            <p role="status" className="mt-4">{f.provider || f.category || f.severity ? "No findings match those filters." : "No open findings. Run a scan to check again."}</p>
          ) : (
            <ul className="mt-4 space-y-4">
              {findings.map((x) => (
                <li key={x.id} className="max-w-3xl rounded border border-slate-300 bg-white p-4">
                  <h3 className="text-lg font-semibold">
                    {x.title}{" "}
                    <span className={`ml-2 inline-block rounded border px-2 py-0.5 align-middle text-sm font-medium ${SEV_STYLE[x.severity] ?? ""}`}>{SEVERITY_LABEL[x.severity] ?? x.severity}</span>
                    <span className="ml-2 inline-block rounded border border-slate-400 bg-white px-2 py-0.5 align-middle text-sm font-medium">{PROVIDER_LABEL[x.provider] ?? x.provider}</span>
                  </h3>
                  <p className="mt-1 break-all text-sm text-slate-800">{x.resource}{x.region ? ` · ${x.region}` : ""} · {PROVIDER_LABEL[x.provider] ?? x.provider} {x.account_ref} · first seen {formatDate(x.first_seen_at)}</p>
                  <p className="mt-2"><span className="font-medium">Why it matters: </span>{x.why}</p>
                  {x.est_monthly_saving_cents != null && <p className="mt-1">About {money(x.est_monthly_saving_cents, x.currency)} per month ({x.provider === "azure" ? "Azure Advisor’s estimate" : "rough estimate"}).</p>}
                  <p className="mt-2"><span className="font-medium">How to fix: </span>{x.fix}</p>
                  {x.status === "acknowledged" ? <p className="mt-2 text-sm">Acknowledged</p> : (
                    <form action={acknowledgeFinding} className="mt-3">
                      <input type="hidden" name="id" value={x.id} />
                      <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Acknowledge<span className="sr-only"> {x.title} on {x.resource}</span></button>
                    </form>
                  )}
                </li>
              ))}
            </ul>
          )}
          {lastPage > 1 && (
            <nav aria-label="Pages" className="mt-4 flex items-center gap-4">
              {f.page > 1 && <Link href={link(f.page - 1)} className="underline">Previous</Link>}
              <span>Page {f.page} of {lastPage}</span>
              {f.page < lastPage && <Link href={link(f.page + 1)} className="underline">Next</Link>}
            </nav>
          )}
        </>
      )}
    </section>
  );
}

const field = "mt-1 min-h-11 w-full rounded border border-slate-500 bg-white px-3";

function ScheduleForm({ kind, s, gap }: { kind: Kind; s: Schedule | undefined; gap: number }) {
  const rule = (s?.month_rule ?? "").split(":");
  const id = (n: string) => `${kind}-${n}`;
  return (
    <form action={saveSchedule} className="mt-3 grid gap-3 sm:grid-cols-2">
      <input type="hidden" name="kind" value={kind} />
      <div>
        <label htmlFor={id("frequency")} className="block text-sm font-medium">How often</label>
        <select id={id("frequency")} name="frequency" defaultValue={s?.frequency ?? "daily"} className={field}>
          <option value="daily">Every day</option><option value="weekly">On chosen days of the week</option>
          <option value="monthly">Once a month</option><option value="interval">Every few hours</option>
        </select>
      </div>
      <div>
        <label htmlFor={id("times")} className="block text-sm font-medium">At these times (up to six)</label>
        <input id={id("times")} name="times" defaultValue={s?.times.join(", ") ?? "03:00"} placeholder="03:00, 15:00" aria-describedby={id("times-help")} className={field} />
        <p id={id("times-help")} className="mt-1 text-xs text-slate-700">24-hour clock, in your company’s time zone. Not used for “every few hours”.</p>
      </div>
      <fieldset className="sm:col-span-2">
        <legend className="text-sm font-medium">Days of the week (for “on chosen days”)</legend>
        <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
          {WEEKDAYS.map((d, i) => (
            <label key={d} className="flex min-h-11 items-center gap-2"><input type="checkbox" name="weekdays" value={i} defaultChecked={s?.weekdays.includes(i) ?? false} /> {d}</label>
          ))}
        </div>
      </fieldset>
      <div>
        <label htmlFor={id("month_type")} className="block text-sm font-medium">Which day (for “once a month”)</label>
        <select id={id("month_type")} name="month_type" defaultValue={rule[0] || "last"} className={field}>
          <option value="date">A day of the month</option><option value="first">The first weekday of the month</option><option value="last">The last day of the month</option>
        </select>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label htmlFor={id("month_day")} className="block text-sm font-medium">Day number</label>
          <input id={id("month_day")} name="month_day" type="number" min={1} max={31} defaultValue={rule[0] === "date" ? rule[1] : 1} className={field} />
        </div>
        <div>
          <label htmlFor={id("month_weekday")} className="block text-sm font-medium">Weekday</label>
          <select id={id("month_weekday")} name="month_weekday" defaultValue={rule[0] === "first" ? rule[1] : "0"} className={field}>
            {WEEKDAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}
          </select>
        </div>
      </div>
      <div>
        <label htmlFor={id("interval_hours")} className="block text-sm font-medium">Hours between scans (for “every few hours”)</label>
        <input id={id("interval_hours")} name="interval_hours" type="number" min={Math.ceil(gap)} max={744} defaultValue={s?.interval_hours ?? 12} className={field} />
      </div>
      <div className="flex items-end">
        <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{s ? "Save changes" : "Create schedule"}<span className="sr-only"> for {KIND_LABEL[kind].toLowerCase()}</span></button>
      </div>
    </form>
  );
}

function ScheduleSection({ data, runs, connected }: { data: ScheduleList; runs: ScheduleRun[]; connected: boolean }) {
  const by = Object.fromEntries(data.schedules.map((s) => [s.kind, s])) as Partial<Record<Kind, Schedule>>;
  return (
    <section id="schedule" aria-labelledby="schedule-h" className="mt-8 scroll-mt-4">
      <h2 id="schedule-h" className="text-lg font-semibold">Schedule</h2>
      <p className="mt-1 max-w-3xl text-sm text-slate-800">
        Choose when scans run. Security checks and cost checks have their own schedules. A scan only looks at your account; it never changes anything.{" "}
        {data.min_gap_hours > 0 && <>Two scans of one kind must be at least {data.min_gap_hours} hours apart. </>}If a scan is already running, the next one waits or is skipped, and you can see that below.
      </p>
      {!connected && <p className="mt-2 max-w-3xl rounded border border-amber-400 bg-amber-50 px-3 py-2 text-sm text-amber-950">Scheduled scans only run once the read-only role above is connected and confirmed. You can set the schedule now.</p>}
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
      <h3 className="mt-4 font-semibold">Recent scheduled runs</h3>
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

const AZ_LABEL: Record<string, string> = {
  pending: "Not checked yet",
  connected: "Connected, read-only access confirmed",
  rejected: "Access rejected: a role allows more than reading",
  error: "Could not check the access",
};

function AzureSection({ azure }: { azure: AzureConnection }) {
  const a = azure.status !== undefined ? azure : null;
  const field = "mt-1 min-h-11 w-full rounded border border-slate-500 px-3";
  const firstSub = a?.subscription_ids[0] ?? "";
  return (
    <div>
      <form action={saveAzure} className="mt-2 grid max-w-3xl gap-3 rounded border border-slate-300 bg-white p-4 sm:grid-cols-2">
        <div>
          <label htmlFor="directory_id" className="block text-sm font-medium">Directory (tenant) id</label>
          <input id="directory_id" name="directory_id" required maxLength={253} defaultValue={a?.directory_id ?? ""} className={field} />
        </div>
        <div>
          <label htmlFor="client_id" className="block text-sm font-medium">Application (client) id</label>
          <input id="client_id" name="client_id" required maxLength={64} defaultValue={a?.client_id ?? ""} className={field} />
        </div>
        <div className="sm:col-span-2">
          <label htmlFor="subscription_ids" className="block text-sm font-medium">Subscription ids (up to five, separated by commas)</label>
          <input id="subscription_ids" name="subscription_ids" required maxLength={400} defaultValue={a?.subscription_ids.join(", ") ?? ""} className={field} />
        </div>
        <div className="sm:col-span-2">
          <label htmlFor="client_secret" className="block text-sm font-medium">Client secret{a?.has_secret ? " (leave empty to keep the saved one)" : ""}</label>
          <input id="client_secret" name="client_secret" type="password" autoComplete="off" maxLength={400} required={!a} aria-describedby="secret-help" className={field} />
          <p id="secret-help" className="mt-1 text-xs text-slate-700">Stored encrypted and never shown again. It is used only to sign in as your read-only app.</p>
        </div>
        <div className="sm:col-span-2">
          <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{a ? "Update connection" : "Save connection"}</button>
        </div>
      </form>

      <div className="mt-4 max-w-3xl rounded border border-slate-300 bg-white p-4">
        <h3 className="font-semibold">Give EsySecure Watch read-only access to Azure</h3>
        <p className="mt-1 text-sm">
          You create an app registration in your own Microsoft Entra directory and give it three read-only roles. We never change anything in your subscriptions.
          Run these steps with the Azure CLI (or do the same in the portal), once for each subscription:
        </p>
        <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm">
          <li>Create the app and its service principal, and note the application (client) id.</li>
          <li>Create a client secret. Azure shows it only once: paste it into the form above.</li>
          <li>Give the app the roles <strong>Reader</strong>, <strong>Security Reader</strong> and <strong>Cost Management Reader</strong> on each subscription. We check before every scan that it holds nothing more than reading roles.</li>
        </ol>
        <pre className="mt-2 overflow-x-auto rounded bg-slate-100 p-3 text-xs" tabIndex={0} aria-label="Azure CLI commands"><code>{azureCliSteps(GUID.test(firstSub) ? firstSub : "").join("\n")}</code></pre>
        {a && (
          <p className="mt-3 flex flex-wrap items-center gap-3">
            <span className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-sm">{AZ_LABEL[a.status]}</span>
            {a.last_checked_at && <span className="text-sm text-slate-700">checked {formatDate(a.last_checked_at)}</span>}
          </p>
        )}
        {a && a.reasons.length > 0 && (
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
            {a.reasons.map((r) => <li key={r}>{azureReasonText(r)}</li>)}
          </ul>
        )}
        {a && (
          <div className="mt-3 flex flex-wrap gap-3">
            <form action={verifyAzure}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Check access now</button></form>
            {a.status === "connected" && <form action={scanNow}><button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Scan now</button></form>}
            <form action={disconnectAzure}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Disconnect</button></form>
          </div>
        )}
      </div>
    </div>
  );
}
