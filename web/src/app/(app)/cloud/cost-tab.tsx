import Link from "next/link";
import { scanNow } from "./actions";
import { formatDate } from "@/lib/labels";
import { accountLabel, amount, lineAmount, type CostView } from "@/lib/cost";

/** The expected monthly cost of what is running now: our estimate from list prices, and the cloud's own figures beside it. */
export function CostTab({ view, hasConnection, anyConnected }: { view: CostView | null; hasConnection: boolean; anyConnected: boolean }) {
  if (!hasConnection) {
    return (
      <div className="mt-6 max-w-3xl rounded border border-slate-300 bg-white p-6">
        <h2 className="text-xl font-semibold">Nothing connected yet</h2>
        <p className="mt-2 text-sm text-slate-800">Connect an AWS account and we will estimate what the servers, disks and addresses you run now cost each month.</p>
        <Link href="/cloud?tab=setup" className="mt-4 inline-flex min-h-11 items-center rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Go to Setup &amp; configuration</Link>
      </div>
    );
  }
  if (!view || view.snapshots.length === 0) {
    return (
      <div className="mt-6 max-w-3xl rounded border border-slate-300 bg-white p-6">
        <h2 className="text-xl font-semibold">No estimate yet</h2>
        <p className="mt-2 text-sm text-slate-800">The estimate is made by each cost scan. It appears after the next scheduled cost scan, or you can start one now.</p>
        {anyConnected && <form action={scanNow} className="mt-4"><button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Scan now</button></form>}
      </div>
    );
  }
  return (
    <div className="mt-6 grid gap-8">
      <p className="max-w-3xl text-sm text-slate-800">
        This is an <strong>estimate</strong> of your monthly bill if what runs today keeps running all month, worked out from public on-demand list prices.
        It is advisory, not your invoice. The cloud’s own figures are shown beside it.
      </p>
      {view.snapshots.map((s) => (
        <section key={`${s.provider}-${s.account}`} aria-label={accountLabel(s)} className="max-w-5xl">
          <h2 className="text-xl font-semibold">{accountLabel(s)}</h2>
          <p className="mt-1 text-sm text-slate-700">Worked out {formatDate(s.taken_at)} from the prices dated {s.price_date}. It is refreshed by every cost scan.</p>
          <dl className="mt-3 grid gap-3 sm:grid-cols-3">
            <div className="rounded border border-slate-300 bg-white p-4">
              <dt className="text-sm">Estimate from what runs now</dt>
              <dd className="text-2xl font-semibold">{amount(s.estimate_total, s.currency)}<span className="text-sm font-normal"> / month</span></dd>
              {s.unknown_lines > 0 && <dd className="mt-1 text-xs text-amber-900">{s.unknown_lines} item{s.unknown_lines === 1 ? "" : "s"} without a known price are not in this total.</dd>}
            </div>
            <div className="rounded border border-slate-300 bg-white p-4">
              <dt className="text-sm">Last month, from the {s.provider_label} bill</dt>
              <dd className="text-2xl font-semibold">{amount(s.last_month, s.currency)}</dd>
            </div>
            <div className="rounded border border-slate-300 bg-white p-4">
              <dt className="text-sm">This month, {s.provider_label}’s forecast</dt>
              <dd className="text-2xl font-semibold">{amount(s.forecast, s.currency)}</dd>
            </div>
          </dl>
          {s.gap && <p className="mt-3 text-sm" data-testid="cost-gap">{s.gap.text}</p>}
          {s.reasons.length > 0 && (
            <ul role="status" className="mt-3 list-disc space-y-1 rounded border border-amber-400 bg-amber-50 py-3 pl-8 pr-4 text-sm text-amber-950">
              {s.reasons.map((r) => <li key={r.kind}>{r.text}{r.kind === "forecast" && r.detail === "access_denied" ? " Update your role stack once to add the forecast permission (Setup & configuration)." : ""}</li>)}
            </ul>
          )}
          <div className="mt-4 overflow-x-auto rounded border border-slate-300 bg-white">
            <table className="w-full min-w-[40rem] text-left text-sm">
              <caption className="sr-only">Estimated monthly cost by service and region</caption>
              <thead className="border-b border-slate-300 bg-slate-50">
                <tr><th scope="col" className="px-3 py-2">Service</th><th scope="col" className="px-3 py-2">Region</th><th scope="col" className="px-3 py-2 text-right">Items</th><th scope="col" className="px-3 py-2">How it is worked out</th><th scope="col" className="px-3 py-2 text-right">Per month</th></tr>
              </thead>
              <tbody>
                {s.lines.length === 0 && <tr><td colSpan={5} className="px-3 py-4">No running servers, disks or addresses were found in the regions checked.</td></tr>}
                {s.lines.map((l, i) => (
                  <tr key={i} className="border-b border-slate-200 last:border-0 align-top">
                    <td className="px-3 py-2 font-medium">{l.service}</td>
                    <td className="px-3 py-2">{l.region}</td>
                    <td className="px-3 py-2 text-right">{l.count}</td>
                    <td className="px-3 py-2">{l.basis}{l.items.length > 0 && <span className="block text-xs text-slate-700">{l.items.join(", ")}{l.count > l.items.length ? ` and ${l.count - l.items.length} more` : ""}</span>}</td>
                    <td className={`px-3 py-2 text-right ${l.monthly === null ? "text-amber-900" : ""}`}>{lineAmount(l, s.currency)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}
      <section className="max-w-3xl rounded border border-slate-300 bg-white p-4">
        <h2 className="text-lg font-semibold">What this estimate leaves out</h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">{view.not_included.map((t) => <li key={t}>{t}</li>)}</ul>
      </section>
    </div>
  );
}
