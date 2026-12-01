import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { FLAG_TEXT, REASON_TEXT, SEVERITY_STYLE, SOURCE_TEXT, cleanKeyFilters, type KeySummary, type ManagedKey } from "@/lib/keys";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { assignOwner, requestDisable, saveSettings, syncNow } from "./actions";

export const metadata: Metadata = { title: { absolute: "API Key Watch · EsySecure Watch" } };
const PAGE = 20;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  synced: { text: "The inventory was refreshed.", error: false },
  settings_saved: { text: "Limits saved.", error: false },
  owner_saved: { text: "Owner saved.", error: false },
  disable_requested: { text: "Approval requested. The owner’s manager has been asked. Nothing changes until they approve, and even then your IT admin does the change by hand.", error: false },
  no_owner: { text: "Assign an owner first, so we know who should approve.", error: true },
  no_approver: { text: "The owner has no manager who can approve this. Ask a human on the IT team to handle it.", error: true },
  pending: { text: "A request for this key is already waiting for approval.", error: true },
  conflict: { text: "That cannot be done right now.", error: true },
  invalid: { text: "Check the values: limits are whole days from 7 to 730, and the owner must be someone in your company.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function KeysPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeKeys) return <NoPermission what="API Key Watch is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  const f = cleanKeyFilters(sp);

  let summary: KeySummary, res;
  try {
    summary = (await api<KeySummary>("/security/keys/summary", { returnTo: "/keys" })).data;
    res = await api<ManagedKey[]>("/security/keys", { returnTo: "/keys", query: { flag: f.flag, source: f.source, limit: PAGE, offset: (f.page - 1) * PAGE } });
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="API Key Watch is not included in your company’s plan. Ask your IT provider about the Pro plan." />;
    throw e;
  }
  const keys = res.data;
  const total = Number(res.headers.get("X-Total-Count") ?? keys.length);
  const lastPage = Math.max(1, Math.ceil(total / PAGE));
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.flag) p.set("flag", f.flag);
    if (f.source) p.set("source", f.source);
    if (page > 1) p.set("page", String(page));
    const s = p.toString();
    return s ? `/keys?${s}` : "/keys";
  };

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">API Key Watch</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        A list of the access keys and app credentials in your connected accounts, with plain-language flags. We read only names, dates and permissions, never a secret.
        Nothing is disabled automatically. Results are advisory, from automated checks.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Summary</h2>
      <dl className="mt-2 grid max-w-3xl grid-cols-2 gap-3 sm:grid-cols-5" data-testid="summary">
        {[["Keys and apps", summary.total], ["Not used", summary.flags.unused], ["Need rotation", summary.flags.old], ["Too much access", summary.flags.overprivileged], ["No owner", summary.flags.no_owner]].map(([k, v]) => (
          <div key={String(k)} className="rounded border border-slate-300 bg-white p-3"><dd className="text-2xl font-semibold">{v}</dd><dt className="text-sm">{k}</dt></div>
        ))}
      </dl>

      <h2 className="mt-8 text-lg font-semibold">Sources</h2>
      {summary.sources.length === 0 ? (
        <p className="mt-1 max-w-3xl">No source has been read yet. Keys are listed from AWS (through your Cloud Watchdog connection), Microsoft 365 or Google Workspace once connected. Then refresh.</p>
      ) : (
        <ul className="mt-1">
          {summary.sources.map((s) => (
            <li key={s.type}>{SOURCE_TEXT[s.type] ?? s.type}: {s.status === "ok" ? `read ${formatDate(s.last_synced_at)}` : `not read (${REASON_TEXT[s.reason ?? ""] ?? "a problem occurred"}); the last list is kept`}</li>
          ))}
        </ul>
      )}
      <form action={syncNow} className="mt-3"><button type="submit" className="min-h-11 rounded bg-leaf-700 px-5 font-medium text-white hover:bg-leaf-800">Refresh now</button></form>

      <h2 className="mt-8 text-lg font-semibold">Limits</h2>
      <form action={saveSettings} className="mt-2 flex flex-wrap items-end gap-4">
        <p><label htmlFor="unused_days" className="block">Flag keys not used for (days)</label><input id="unused_days" name="unused_days" type="number" min={7} max={730} defaultValue={summary.unused_days} className="min-h-11 w-28 rounded border border-slate-500 px-2" /></p>
        <p><label htmlFor="rotate_days" className="block">Flag keys older than (days)</label><input id="rotate_days" name="rotate_days" type="number" min={7} max={730} defaultValue={summary.rotate_days} className="min-h-11 w-28 rounded border border-slate-500 px-2" /></p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Save limits</button>
      </form>

      <h2 className="mt-8 text-lg font-semibold">Keys</h2>
      <form method="get" className="mt-2 flex flex-wrap items-end gap-3">
        <p><label htmlFor="flag" className="block text-sm font-medium">Flag</label>
          <select id="flag" name="flag" defaultValue={f.flag} className="min-h-11 rounded border border-slate-500 bg-white px-2"><option value="">Any</option>{Object.entries(FLAG_TEXT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></p>
        <p><label htmlFor="source" className="block text-sm font-medium">Source</label>
          <select id="source" name="source" defaultValue={f.source} className="min-h-11 rounded border border-slate-500 bg-white px-2"><option value="">All</option>{Object.entries(SOURCE_TEXT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Filter</button>
      </form>
      {keys.length === 0 ? (
        <p className="mt-4">No keys to show. That means our checks found nothing to list, not that nothing can go wrong.</p>
      ) : (
        <ul className="mt-4 space-y-4">
          {keys.map((k) => (
            <li key={k.id} id={`k-${k.id}`} className="max-w-4xl rounded border border-slate-300 bg-white p-4">
              <h3 className="font-semibold"><span className="font-mono">{k.label}</span>{k.name && ` · ${k.name}`} <span className="ml-1 text-sm font-normal text-slate-700">{SOURCE_TEXT[k.source] ?? k.source}</span></h3>
              <p className="mt-1 text-sm">Created {formatDate(k.created)} · {k.kind === "access_key" ? `last used ${k.last_used ? formatDate(k.last_used) : "never"}` : "last use unknown"} · {k.status === "disable_approved" ? "disable approved, waiting for your admin to do it" : k.status}</p>
              <p className="mt-2 flex flex-wrap gap-2">
                {k.flags.length === 0 ? <span className="text-sm">No flags.</span> : k.flags.map((fl) => (
                  <span key={fl.code} title={fl.why} className={`rounded border px-2 py-0.5 text-xs font-semibold ${SEVERITY_STYLE[fl.severity] ?? ""}`}>{FLAG_TEXT[fl.code] ?? fl.code} · {fl.severity}</span>
                ))}
              </p>
              {k.flags.map((fl) => (<p key={fl.code} className="mt-2 text-sm"><strong>{fl.title}.</strong> {fl.why} <em>How to fix:</em> {fl.fix}</p>))}
              <form action={assignOwner} className="mt-3 flex flex-wrap items-end gap-2">
                <input type="hidden" name="id" value={k.id} />
                <p><label htmlFor={`o-${k.id}`} className="block text-sm font-medium">Owner (email)</label>
                  <input id={`o-${k.id}`} name="owner_email" type="email" defaultValue={k.owner?.email ?? ""} placeholder="name@company.com" className="min-h-11 w-64 rounded border border-slate-500 px-2" /></p>
                <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100" aria-label={`Save owner for ${k.label}`}>Save owner</button>
              </form>
              {k.status === "active" && (
                <form action={requestDisable} className="mt-2">
                  <input type="hidden" name="id" value={k.id} />
                  <button type="submit" className="min-h-11 rounded border border-red-700 px-4 font-medium text-red-900 hover:bg-red-50" aria-label={`Request approval to disable ${k.label}`}>Request approval to disable</button>
                </form>
              )}
            </li>
          ))}
        </ul>
      )}
      <nav aria-label="Pages" className="mt-4 flex items-center gap-3">
        {f.page > 1 && <Link href={link(f.page - 1)} className="underline">Previous</Link>}
        <span>Page {f.page} of {lastPage}</span>
        {f.page < lastPage && <Link href={link(f.page + 1)} className="underline">Next</Link>}
      </nav>
    </section>
  );
}
