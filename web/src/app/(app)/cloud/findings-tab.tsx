import Link from "next/link";
import { acknowledgeFinding, scanNow } from "./actions";
import { SEV_STYLE } from "./notices";
import { formatDate } from "@/lib/labels";
import { SEVERITY_LABEL } from "@/lib/security";
import { PROVIDER_LABEL, money, reasonText, savingsLine, type Finding, type Scan, type Summary } from "@/lib/watchdog";

export type Filters = { provider: string; category: string; severity: string; page: number };

export function FindingsTab(props: { summary: Summary | null; scans: Scan[]; findings: Finding[]; total: number; f: Filters; lastPage: number; link: (page: number) => string; anyConnected: boolean; hasConnection: boolean }) {
  const { summary, scans, findings, f, lastPage, link, anyConnected, hasConnection } = props;
  if (!hasConnection || !summary) {
    return (
      <div className="mt-6 max-w-3xl rounded border border-slate-300 bg-white p-6">
        <h2 className="text-xl font-semibold">Nothing connected yet</h2>
        <p className="mt-2 text-sm text-slate-800">Connect an AWS account or an Azure subscription and your findings will appear here, with what to fix and in what order.</p>
        <Link href="/cloud?tab=setup" className="mt-4 inline-flex min-h-11 items-center rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Go to Setup &amp; configuration</Link>
      </div>
    );
  }
  return (
    <div className="mt-6">
      <div className="flex flex-wrap items-center gap-3 rounded border border-slate-300 bg-white px-4 py-3 text-sm">
        <span>
          {scans[0] ? <>Last scan: {scans[0].status === "done" ? "finished" : scans[0].status} {formatDate(scans[0].finished_at ?? scans[0].started_at)}
            {scans[0].reason && scans[0].status === "done" && <span> (partial: {scans[0].reason.split(",").map(reasonText).join(" ")})</span>}
            {scans[0].reason && scans[0].status === "failed" && <span> ({scans[0].reason.split(",").map(reasonText).join(" ")})</span>}</> : "No scan has run yet."}
        </span>
        <span className="ml-auto flex flex-wrap items-center gap-3">
          <Link href="/cloud?tab=setup&open=schedule#schedule" className="inline-flex min-h-11 items-center underline">Change schedule</Link>
          {anyConnected && <form action={scanNow}><button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Scan now</button></form>}
        </span>
      </div>

          <h2 className="mt-8 text-xl font-semibold">Summary</h2>
          <dl className="mt-3 grid gap-3 sm:grid-cols-4">
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Advisory score</dt><dd className="text-2xl font-semibold">{summary.advisory_score}<span className="text-sm font-normal"> / 100</span></dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">High / medium / low</dt><dd className="text-2xl font-semibold">{summary.open_security.high} / {summary.open_security.medium} / {summary.open_security.low}</dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Cost items</dt><dd className="text-2xl font-semibold">{summary.open_cost}</dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Possible monthly saving</dt><dd className="text-2xl font-semibold">{savingsLine(summary.savings_by_currency)}</dd></div>
          </dl>
          <p className="mt-2 max-w-3xl text-sm text-slate-700">
            {summary.note} AWS savings are rough estimates from list prices; Azure savings are Azure Advisor’s own figures. Amounts in different currencies are shown separately and never added together.
          </p>
          <h2 className="mt-10 text-xl font-semibold">Findings</h2>
          <form method="get" action="/cloud" role="search" aria-label="Filter findings" className="mt-2 flex flex-wrap items-end gap-3">
            <input type="hidden" name="tab" value="findings" />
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
    </div>
  );
}
