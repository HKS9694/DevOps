import type { Metadata } from "next";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { CATEGORY_LABEL } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

export const metadata: Metadata = { title: "Quality report" };

type Summary = {
  month: string; note: string; sla_minutes: number; tickets_resolved: number; tickets_scored: number; unscored_resolved: number;
  avg_score: number | null; avg_time_to_resolution_minutes: number | null; p90_time_to_resolution_minutes: number | null;
  within_sla_pct: number | null; correctness: Record<string, number>; tone_assessed: number; avg_tone: number | null;
  methods: Record<string, number>; by_category: Record<string, { tickets: number; avg_score: number | null }>;
};

const CORRECT_LABEL: Record<string, string> = { correct: "Correct", unclear: "Unclear", incorrect: "Incorrect", not_assessed: "Not assessed" };
const val = (v: number | null, unit = "") => (v === null ? "–" : `${v}${unit}`);

export default async function QaPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me, tenantId } = await getContext();
  if (!uiRights(me).canSeeQa) return <NoPermission what="The quality report is available to company administrators and IT staff." />;
  const raw = (await searchParams).month;
  const wanted = Array.isArray(raw) ? raw[0] : raw;
  const month = wanted && /^\d{4}-(0[1-9]|1[0-2])$/.test(wanted) ? wanted : undefined; // else: current month
  let s: Summary;
  try {
    s = (await api<Summary>("/qa/summary", { tenantId, query: { month }, returnTo: "/qa" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="You do not have access to this report." />;
    throw e;
  }
  const rows = Object.entries(s.by_category);
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Quality report</h1>
      <form method="get" action="/qa" className="mt-3 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="month" className="block text-sm font-medium">Month</label>
          <input id="month" name="month" type="month" defaultValue={s.month} className="mt-1 min-h-11 rounded border border-slate-500 px-3" />
        </div>
        <button type="submit" className="min-h-11 rounded bg-blue-800 px-4 font-medium text-white hover:bg-blue-900">Show</button>
      </form>
      <p className="mt-3 max-w-3xl rounded border border-slate-300 bg-white p-3 text-sm">{s.note} Scores combine time to resolution (target {s.sla_minutes} minutes) with an AI review of the resolution note where one exists.</p>

      <h2 className="mt-6 text-lg font-semibold">Summary for {s.month}</h2>
      <dl className="mt-2 grid max-w-3xl grid-cols-2 gap-3 sm:grid-cols-3">
        {[
          ["Tickets resolved", String(s.tickets_resolved)],
          ["Tickets scored", String(s.tickets_scored)],
          ["Waiting to be scored", String(s.unscored_resolved)],
          ["Average score", val(s.avg_score, " / 100")],
          ["Average time to resolution", val(s.avg_time_to_resolution_minutes, " min")],
          ["Slowest 10% took at least", val(s.p90_time_to_resolution_minutes, " min")],
          ["Resolved within target", val(s.within_sla_pct, "%")],
          ["Average tone (AI-reviewed)", s.avg_tone === null ? "–" : `${s.avg_tone} / 5`],
        ].map(([k, v]) => (
          <div key={k} className="rounded border border-slate-300 bg-white p-3">
            <dt className="text-sm text-slate-800">{k}</dt>
            <dd className="mt-1 text-xl font-semibold">{v}</dd>
          </div>
        ))}
      </dl>

      <h2 className="mt-6 text-lg font-semibold">Resolution correctness</h2>
      {Object.keys(s.correctness).length === 0 ? <p className="mt-2">No scored tickets this month.</p> : (
        <table className="mt-2 w-full max-w-xl border-collapse bg-white text-left">
          <caption className="sr-only">Number of tickets by correctness assessment</caption>
          <thead><tr className="border-b border-slate-400 text-sm"><th scope="col" className="px-3 py-2">Assessment</th><th scope="col" className="px-3 py-2">Tickets</th><th scope="col" className="px-3 py-2">Share</th></tr></thead>
          <tbody>
            {Object.entries(s.correctness).map(([k, n]) => (
              <tr key={k} className="border-b border-slate-200">
                <td className="px-3 py-2">{CORRECT_LABEL[k] ?? k}</td>
                <td className="px-3 py-2">{n}</td>
                <td className="px-3 py-2"><meter min={0} max={s.tickets_scored} value={n} aria-label={`${CORRECT_LABEL[k] ?? k}: ${n} of ${s.tickets_scored}`} className="h-4 w-40" /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2 className="mt-6 text-lg font-semibold">By category</h2>
      {rows.length === 0 ? <p className="mt-2">No scored tickets this month.</p> : (
        <table className="mt-2 w-full max-w-xl border-collapse bg-white text-left">
          <caption className="sr-only">Average score by ticket category</caption>
          <thead><tr className="border-b border-slate-400 text-sm"><th scope="col" className="px-3 py-2">Category</th><th scope="col" className="px-3 py-2">Tickets</th><th scope="col" className="px-3 py-2">Average score</th></tr></thead>
          <tbody>
            {rows.map(([c, v]) => (
              <tr key={c} className="border-b border-slate-200">
                <td className="px-3 py-2">{CATEGORY_LABEL[c] ?? c}</td>
                <td className="px-3 py-2">{v.tickets}</td>
                <td className="px-3 py-2">{val(v.avg_score, " / 100")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
