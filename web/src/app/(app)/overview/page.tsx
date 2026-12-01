import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import {
  MODULE_LABEL, PLAN_TEXT, SEVERITY_ORDER, SEVERITY_TEXT, STATUS_CHOICES, STATUS_TEXT, cleanOverviewFilters, scoreBand,
  type HistoryPoint, type Plan, type Risk, type SecFinding, type SecScan,
} from "@/lib/overview";
import { uiRights } from "@/lib/roles";
import { changeStatus, requestFix } from "./actions";

export const metadata: Metadata = { title: { absolute: "Security overview · EsySecure Watch" } };
const PAGE = 20;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  status_saved: { text: "Status saved.", error: false },
  fix_requested: { text: "Approval requested. The person’s manager has been asked; nothing changes until they approve.", error: false },
  pick_status: { text: "Choose a status first.", error: true },
  fix_no_manager: { text: "This person has no manager who can approve a reset. Ask an IT administrator to handle it.", error: true },
  fix_pending: { text: "A password reset for this person is already waiting for approval.", error: true },
  fix_unavailable: { text: "There is no automatic fix for this finding. Follow the steps shown on it.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};
const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-200 text-red-950 border-red-400",
  high: "bg-red-100 text-red-950 border-red-300",
  medium: "bg-amber-100 text-amber-950 border-amber-400",
  low: "bg-slate-100 text-slate-900 border-slate-300",
};

export default async function OverviewPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeOverview) return <NoPermission what="The security overview is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];

  let plan: Plan, risk: Risk;
  try {
    plan = (await api<Plan>("/security/plan", { returnTo: "/overview" })).data;
    risk = (await api<Risk>("/security/risk", { returnTo: "/overview" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="No security module is included in your company’s plan yet. Ask your IT provider about the Starter or Pro plan." />;
    throw e;
  }
  const f = cleanOverviewFilters(sp, risk.modules);
  const [history, scans, found] = await Promise.all([
    api<HistoryPoint[]>("/security/risk/history", { returnTo: "/overview", query: { limit: 14 } }),
    api<SecScan[]>("/security/scans", { returnTo: "/overview", query: { limit: 10 } }),
    api<SecFinding[]>("/security/findings", { returnTo: "/overview", query: { module: f.module, severity: f.severity, status: f.status, limit: PAGE, offset: (f.page - 1) * PAGE } }),
  ]);
  const findings = found.data;
  const total = Number(found.headers.get("X-Total-Count") ?? findings.length);
  const lastPage = Math.max(1, Math.ceil(total / PAGE));
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.module) p.set("module", f.module);
    if (f.severity) p.set("severity", f.severity);
    if (f.status !== "active") p.set("status", f.status);
    if (page > 1) p.set("page", String(page));
    const s = p.toString();
    return s ? `/overview?${s}` : "/overview";
  };

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Security overview</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        One place for what our automated checks found across your modules. Plan: <strong>{PLAN_TEXT[plan.plan] ?? plan.plan}</strong> · modules on: {plan.enabled_modules.map((m) => MODULE_LABEL[m] ?? m).join(", ") || "none"}.
        Results are advisory, not a guarantee or a certification.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Advisory risk score</h2>
      <div className="mt-2 max-w-3xl rounded border border-slate-300 bg-white p-4">
        <p className="text-3xl font-semibold">{risk.score}<span className="text-base font-normal"> / 100</span> <span className="ml-2 text-base font-normal text-slate-700">{scoreBand(risk.score)}</span></p>
        <p className="mt-1"><meter min={0} max={100} value={risk.score} aria-label="Advisory risk score" className="h-3 w-full" /></p>
        <p className="mt-2 text-sm text-slate-700">{risk.note}</p>
        <details className="mt-2 text-sm">
          <summary className="min-h-8 cursor-pointer font-medium">How the score is worked out</summary>
          <p className="mt-1">{risk.formula}</p>
        </details>
        {Object.keys(risk.breakdown).length > 0 && (
          <table className="mt-3 w-full text-left text-sm">
            <caption className="sr-only">Open findings and score points per module</caption>
            <thead><tr className="border-b border-slate-300"><th scope="col" className="py-1 pr-3">Module</th><th scope="col" className="py-1 pr-3">Open findings</th><th scope="col" className="py-1">Points lost</th></tr></thead>
            <tbody>
              {Object.entries(risk.breakdown).map(([m, b]) => (
                <tr key={m} className="border-b border-slate-200">
                  <td className="py-1 pr-3">{MODULE_LABEL[m] ?? m}</td>
                  <td className="py-1 pr-3">{b.open} ({SEVERITY_ORDER.filter((s) => b.by_severity[s]).map((s) => `${b.by_severity[s]} ${SEVERITY_TEXT[s].toLowerCase()}`).join(", ")})</td>
                  <td className="py-1">{b.points}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {history.data.length > 0 && (
          <details className="mt-3 text-sm">
            <summary className="min-h-8 cursor-pointer font-medium">Recent history</summary>
            <ul className="mt-1 grid grid-cols-2 gap-x-6 sm:grid-cols-3">
              {[...history.data].reverse().map((h) => <li key={h.computed_at}>{formatDate(h.computed_at)}: <strong>{h.score}</strong></li>)}
            </ul>
          </details>
        )}
      </div>

      <h2 className="mt-8 text-lg font-semibold">Findings</h2>
      <form method="get" action="/overview" role="search" aria-label="Filter findings" className="mt-2 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="module" className="block text-sm font-medium">Module</label>
          <select id="module" name="module" defaultValue={f.module} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            <option value="">All</option>
            {risk.modules.map((m) => <option key={m} value={m}>{MODULE_LABEL[m] ?? m}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="severity" className="block text-sm font-medium">Severity</label>
          <select id="severity" name="severity" defaultValue={f.severity} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            <option value="">Any</option>
            {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{SEVERITY_TEXT[s]}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="status" className="block text-sm font-medium">Status</label>
          <select id="status" name="status" defaultValue={f.status} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            <option value="active">Open or acknowledged</option>
            {["open", "acknowledged", "fixed", "ignored"].map((s) => <option key={s} value={s}>{STATUS_TEXT[s]}</option>)}
          </select>
        </div>
        <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Filter</button>
      </form>
      {findings.length === 0 ? (
        <p role="status" className="mt-4">{f.module || f.severity || f.status !== "active" ? "No findings match those filters." : "No open findings. That means our checks found nothing to report, not that nothing can go wrong."}</p>
      ) : (
        <ul className="mt-4 space-y-4">
          {findings.map((x) => (
            <li key={x.id} id={`f-${x.id}`} className="max-w-3xl scroll-mt-4 rounded border border-slate-300 bg-white p-4">
              <h3 className="text-lg font-semibold break-words">
                {x.title}{" "}
                <span className={`ml-2 inline-block rounded border px-2 py-0.5 align-middle text-sm font-medium ${SEV_STYLE[x.severity]}`}>{SEVERITY_TEXT[x.severity]}</span>
              </h3>
              <p className="mt-1 text-sm text-slate-800">{MODULE_LABEL[x.module] ?? x.module} · {STATUS_TEXT[x.status]} · first seen {formatDate(x.first_seen)}</p>
              <p className="mt-2"><span className="font-medium">Why it matters: </span>{x.why}</p>
              <p className="mt-1"><span className="font-medium">How to fix: </span>{x.fix}</p>
              <div className="mt-3 flex flex-wrap items-end gap-3">
                <form action={changeStatus} className="flex flex-wrap items-end gap-2">
                  <input type="hidden" name="id" value={x.id} />
                  <div>
                    <label htmlFor={`s-${x.id}`} className="block text-sm font-medium">Mark as<span className="sr-only"> for {x.title}</span></label>
                    <select id={`s-${x.id}`} name="status" defaultValue="" className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
                      <option value="" disabled>Choose…</option>
                      {STATUS_CHOICES.filter((s) => s !== x.status).map((s) => <option key={s} value={s}>{STATUS_TEXT[s]}</option>)}
                    </select>
                  </div>
                  <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Save<span className="sr-only"> status of {x.title}</span></button>
                </form>
                {x.can_fix && (
                  <form action={requestFix}>
                    <input type="hidden" name="id" value={x.id} />
                    <button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Ask for a password reset<span className="sr-only"> for {x.title}</span></button>
                    <p className="mt-1 max-w-xs text-xs text-slate-700">Their manager must approve it first; nothing changes before that.</p>
                  </form>
                )}
              </div>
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

      <h2 className="mt-8 text-lg font-semibold">Recent scans</h2>
      {scans.data.length === 0 ? <p role="status" className="mt-2">No scans yet.</p> : (
        <div className="mt-2 overflow-x-auto">
          <table className="w-full min-w-[32rem] border-collapse bg-white text-left text-sm">
            <caption className="sr-only">Most recent scans</caption>
            <thead><tr className="border-b border-slate-300"><th scope="col" className="px-3 py-2">When</th><th scope="col" className="px-3 py-2">Module</th><th scope="col" className="px-3 py-2">Result</th><th scope="col" className="px-3 py-2">New</th><th scope="col" className="px-3 py-2">Open</th></tr></thead>
            <tbody>
              {scans.data.map((s) => (
                <tr key={s.id} className="border-b border-slate-200">
                  <td className="px-3 py-2">{formatDate(s.finished_at ?? s.started_at)}</td>
                  <td className="px-3 py-2">{MODULE_LABEL[s.module] ?? s.module}</td>
                  <td className="px-3 py-2">{s.status === "done" ? "Finished" : s.status === "failed" ? `Failed${s.reason ? ` (${s.reason.replace(/_/g, " ")})` : ""}` : "Running"}</td>
                  <td className="px-3 py-2">{s.findings_new}</td>
                  <td className="px-3 py-2">{s.findings_open}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
