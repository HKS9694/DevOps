import { api } from "@/lib/backend";
import { consoleSlug, href, PLANS } from "@/lib/owner";

type Overview = { companies: { active: number; suspended: number; total: number }; plans: Record<string, number>; new_enquiries: number };

export default async function OwnerOverview() {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH)!;
  const o = (await api<Overview>("/owner/overview", { returnTo: href(s) })).data;
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Overview</h1>
      <dl className="mt-4 grid max-w-3xl grid-cols-2 gap-3 sm:grid-cols-4">
        {[["Companies", o.companies.total], ["Active", o.companies.active], ["Suspended", o.companies.suspended], ["New enquiries", o.new_enquiries]].map(([k, v]) => (
          <div key={k} className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm text-slate-800">{k}</dt><dd className="text-2xl font-semibold">{v}</dd></div>
        ))}
      </dl>
      <h2 className="mt-6 text-lg font-semibold">Companies by plan</h2>
      <ul className="mt-2 flex max-w-3xl flex-wrap gap-3">
        {PLANS.map((p) => <li key={p} className="rounded border border-slate-300 bg-white px-3 py-2"><span className="capitalize">{p}</span>: <strong>{o.plans[p] ?? 0}</strong></li>)}
      </ul>
      <p className="mt-6 max-w-2xl text-sm text-slate-800">This console shows counts, status and health only. It never shows a company&apos;s tickets, findings, employees&apos; emails or secrets.</p>
    </section>
  );
}
