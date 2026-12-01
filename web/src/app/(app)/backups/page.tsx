import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { CHECK_TEXT, REASON_TEXT, RESTORE_STATUS_TEXT, SEVERITY_STYLE, sandboxReason, type RestoreTestRow, type Sandbox, TYPE_TEXT, cleanBackupFilters, recoveryText, type BackupResource, type BackupSummary } from "@/lib/backups";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { checkNow, connectSandbox, removeSandbox, requestRestore, saveSettings, setCritical, verifySandbox } from "./actions";

export const metadata: Metadata = { title: { absolute: "Backup Restore Verifier · EsySecure Watch" } };
const PAGE = 20;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  checked: { text: "The check finished. Nothing was changed in your cloud account.", error: false },
  saved: { text: "Saved.", error: false },
  marked: { text: "Saved. The results were recalculated.", error: false },
  too_soon: { text: "A check ran a moment ago. Try again in a minute.", error: true },
  invalid: { text: "Hours must be a whole number from 1 to 168.", error: true },
  sandbox_saved: { text: "Sandbox saved. Create the role in that account with the trust details below, then press Check the sandbox role.", error: false },
  sandbox_checked: { text: "The sandbox role was checked.", error: false },
  sandbox_removed: { text: "The sandbox was disconnected. Test restores are off.", error: false },
  restore_requested: { text: "Approval requested from another administrator. Nothing is created in any account until they approve.", error: false },
  same_account: { text: "The sandbox must be a different AWS account from the one being checked.", error: true },
  bad_sandbox: { text: "Enter a 12-digit account id, the ARN of an IAM role in that account, and a region such as ap-south-1.", error: true },
  no_sandbox: { text: "Connect and check a sandbox account first. Test restores run only there.", error: true },
  no_approver: { text: "A second administrator is needed to approve a test restore. Ask a human on the IT team to handle it.", error: true },
  not_rds: { text: "Test restores support RDS databases only for now.", error: true },
  no_snapshot: { text: "No good snapshot with a reference was found for this database yet.", error: true },
  too_large: { text: "This database is larger than the limit for a test restore.", error: true },
  busy: { text: "A test restore for this database is already in progress.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function BackupsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeBackups) return <NoPermission what="The Backup Restore Verifier is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  const f = cleanBackupFilters(sp);

  let s: BackupSummary, res, sandbox: Sandbox, tests: RestoreTestRow[];
  try {
    s = (await api<BackupSummary>("/security/backups/summary", { returnTo: "/backups" })).data;
    sandbox = (await api<Sandbox>("/security/backups/sandbox", { returnTo: "/backups" })).data;
    tests = (await api<RestoreTestRow[]>("/security/backups/restore-tests", { returnTo: "/backups" })).data;
    res = await api<BackupResource[]>("/security/backups", { returnTo: "/backups", query: { type: f.type, only_gaps: f.gaps ? "true" : "", limit: PAGE, offset: (f.page - 1) * PAGE } });
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="The Backup Restore Verifier is not included in your company’s plan. Ask your IT provider about the Pro plan." />;
    throw e;
  }
  const rows = res.data;
  const total = Number(res.headers.get("X-Total-Count") ?? rows.length);
  const lastPage = Math.max(1, Math.ceil(total / PAGE));
  const r = s.readiness;
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.type) p.set("type", f.type);
    if (f.gaps) p.set("gaps", "1");
    if (page > 1) p.set("page", String(page));
    const q = p.toString();
    return q ? `/backups?${q}` : "/backups";
  };

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Backup Restore Verifier</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        Checks, read-only, whether your important systems are backed up, whether the backups are protected from deletion and whether a copy exists in another region.
        It never changes anything in your account. The results and the recovery time are advisory estimates, not a guarantee that data can be recovered.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>{notice.text}</p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Summary</h2>
      <dl className="mt-2 grid max-w-3xl grid-cols-2 gap-3 sm:grid-cols-4" data-testid="summary">
        <div className="rounded border border-slate-300 bg-white p-3"><dd className="text-2xl font-semibold">{r.percent === null ? "-" : `${r.percent}%`}</dd><dt className="text-sm">Ransomware readiness</dt></div>
        <div className="rounded border border-slate-300 bg-white p-3"><dd className="text-2xl font-semibold">{recoveryText(r.recovery.seconds)}</dd><dt className="text-sm">{r.recovery.basis === "measured" ? "Recovery time (measured)" : "Recovery time (rough estimate, not measured)"}</dt></div>
        <div className="rounded border border-slate-300 bg-white p-3"><dd className="text-2xl font-semibold">{s.gaps}</dd><dt className="text-sm">Gaps to close</dt></div>
        <div className="rounded border border-slate-300 bg-white p-3"><dd className="text-2xl font-semibold">{r.critical_ok} / {r.critical_total}</dd><dt className="text-sm">Critical resources passing every check</dt></div>
      </dl>
      <p className="mt-2 text-sm">{s.last_scan ? `Last check: ${s.last_scan.status === "done" ? "finished" : "failed"} ${formatDate(s.last_scan.finished_at)}${s.last_scan.reason === "partial_read" ? ". Some services could not be read; their results are unchanged." : ""}` : "No check has run yet. It needs your AWS account to be connected on the Cloud page."}</p>
      <div className="mt-3 flex flex-wrap gap-3">
        <form action={checkNow}><button type="submit" className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">Check now</button></form>
        <a href="/backups/report" className="inline-flex min-h-11 items-center rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Download report (PDF)</a>
      </div>

      <h2 className="mt-8 text-lg font-semibold">How fresh a backup must be</h2>
      <form action={saveSettings} className="mt-2 flex flex-wrap items-end gap-3">
        <p><label htmlFor="freshness_hours" className="block">Newest good backup must be younger than (hours)</label>
          <input id="freshness_hours" name="freshness_hours" type="number" min={1} max={168} defaultValue={r.freshness_hours} className="min-h-11 w-28 rounded border border-slate-500 px-2" /></p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Save</button>
      </form>

      <h2 id="sandbox" className="mt-8 text-lg font-semibold">Test restore (optional, off until you set it up)</h2>
      <p className="mt-1 max-w-3xl">
        A test restore proves a backup can really be restored. It runs <strong>only</strong> in a separate sandbox AWS account that you create, never in your production account,
        and only after another administrator approves each run. It restores one RDS database snapshot into a small temporary database, measures the time, then deletes it and checks nothing is left.
        It costs a little. Today it supports RDS only.
      </p>
      {sandbox.connected ? (
        <div className="mt-3 max-w-3xl rounded border border-green-400 bg-green-50 p-3 text-green-950" data-testid="sandbox-state">
          Sandbox connected: account {sandbox.account_id}, region {sandbox.region}.
        </div>
      ) : sandbox.account_id ? (
        <div className="mt-3 max-w-3xl rounded border border-slate-300 bg-white p-3" data-testid="sandbox-state">
          <p>Sandbox saved but not usable yet ({sandbox.status}{sandbox.reasons && sandbox.reasons.length ? `: ${sandbox.reasons.map(sandboxReason).join("; ")}` : ""}).</p>
          <p className="mt-2 text-sm">In the sandbox account create an IAM role named in the ARN below that trusts AWS account <span className="font-mono">{sandbox.trust_account_id ?? "(our account id)"}</span> with the external ID <span className="font-mono">{sandbox.external_id}</span>.
            Its permissions may only read, plus these actions limited by a tag condition: rds:RestoreDBInstanceFromDBSnapshot, rds:DeleteDBInstance, rds:AddTagsToResource. The snapshots must be shared with the sandbox account.</p>
        </div>
      ) : (
        <p className="mt-3" data-testid="sandbox-state">No sandbox connected. Test restores are not available.</p>
      )}
      <form action={connectSandbox} className="mt-3 flex flex-wrap items-end gap-3">
        <p><label htmlFor="sb_account" className="block text-sm font-medium">Sandbox account id</label><input id="sb_account" name="account_id" required maxLength={12} defaultValue={sandbox.account_id ?? ""} className="min-h-11 w-40 rounded border border-slate-500 px-2" /></p>
        <p><label htmlFor="sb_role" className="block text-sm font-medium">Sandbox role ARN</label><input id="sb_role" name="role_arn" required defaultValue={sandbox.role_arn ?? ""} className="min-h-11 w-96 max-w-full rounded border border-slate-500 px-2" /></p>
        <p><label htmlFor="sb_region" className="block text-sm font-medium">Region</label><input id="sb_region" name="region" required maxLength={20} defaultValue={sandbox.region ?? ""} className="min-h-11 w-32 rounded border border-slate-500 px-2" /></p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Save sandbox</button>
      </form>
      {sandbox.account_id && (
        <div className="mt-3 flex flex-wrap gap-3">
          <form action={verifySandbox}><button type="submit" className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">Check the sandbox role</button></form>
          <form action={removeSandbox}><button type="submit" className="min-h-11 rounded border border-red-700 px-5 font-medium text-red-900 hover:bg-red-50">Disconnect the sandbox</button></form>
        </div>
      )}
      {tests.length > 0 && (
        <table className="mt-4 w-full max-w-3xl text-left">
          <caption className="sr-only">Test restores</caption>
          <thead><tr className="border-b border-slate-400"><th className="py-2 pr-4" scope="col">Database</th><th className="pr-4" scope="col">Result</th><th className="pr-4" scope="col">Measured time</th><th scope="col">Cleanup</th></tr></thead>
          <tbody>{tests.map((t) => (
            <tr key={t.id} className="border-b border-slate-200">
              <th scope="row" className="py-2 pr-4 font-normal">{t.resource}</th>
              <td className="pr-4">{RESTORE_STATUS_TEXT[t.status] ?? t.status}{t.reason ? ` (${REASON_TEXT[t.reason] ?? "a problem occurred"})` : ""}</td>
              <td className="pr-4">{t.measured_seconds ? recoveryText(t.measured_seconds) : "-"}</td>
              <td>{t.cleanup === "done" ? "Verified" : t.cleanup === "failed" ? "Something was left behind: check the findings" : "Pending"}</td>
            </tr>))}</tbody>
        </table>
      )}

      <h2 className="mt-8 text-lg font-semibold">Resources</h2>
      <form method="get" className="mt-2 flex flex-wrap items-end gap-3">
        <p><label htmlFor="type" className="block text-sm font-medium">Type</label>
          <select id="type" name="type" defaultValue={f.type} className="min-h-11 rounded border border-slate-500 bg-white px-2"><option value="">All</option>{Object.entries(TYPE_TEXT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></p>
        <p className="flex items-center gap-2"><input id="gaps" type="checkbox" name="gaps" value="1" defaultChecked={f.gaps} className="size-5" /><label htmlFor="gaps">Only resources with gaps</label></p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Filter</button>
      </form>
      {rows.length === 0 ? <p className="mt-4">Nothing to show. That means our checks found nothing to list, not that nothing can go wrong.</p> : (
        <ul className="mt-4 space-y-4">
          {rows.map((x) => (
            <li key={x.id} id={`r-${x.id}`} className="max-w-4xl rounded border border-slate-300 bg-white p-4">
              <h3 className="font-semibold">{x.name} <span className="ml-1 text-sm font-normal text-slate-700">{TYPE_TEXT[x.type] ?? x.type} · {x.region}</span></h3>
              <p className="mt-1 text-sm">{x.critical ? "Critical" : "Not critical"}{x.critical_override !== null ? " (set by you)" : ""} · last good backup {x.last_ok ? formatDate(x.last_ok) : "none found"} · protected from deletion: {x.immutable ? "yes" : "no"} · copy in another region: {x.cross_region ? "yes" : "no"}</p>
              <p className="mt-2 flex flex-wrap gap-2">
                {x.checks.length === 0 ? <span className="text-sm">{x.critical ? "No gaps found." : "Not checked (not critical)."}</span> : x.checks.map((c) => (
                  <span key={c.code} title={c.why} className={`rounded border px-2 py-0.5 text-xs font-semibold ${SEVERITY_STYLE[c.severity] ?? ""}`}>{CHECK_TEXT[c.code] ?? c.code} · {c.severity}</span>
                ))}
              </p>
              {x.checks.map((c) => <p key={c.code} className="mt-2 text-sm"><strong>{c.title}.</strong> {c.why} <em>How to fix:</em> {c.fix}</p>)}
              {x.type === "rds" && sandbox.connected && (
                <form action={requestRestore} className="mt-3">
                  <input type="hidden" name="id" value={x.id} />
                  <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100" aria-label={`Request a test restore of ${x.name}`}>Request a test restore</button>
                </form>
              )}
              <form action={setCritical} className="mt-3 flex flex-wrap items-end gap-2">
                <input type="hidden" name="id" value={x.id} />
                <p><label htmlFor={`c-${x.id}`} className="block text-sm font-medium">Treat as critical?</label>
                  <select id={`c-${x.id}`} name="critical" defaultValue={x.critical_override === null ? "" : x.critical_override ? "yes" : "no"} className="min-h-11 rounded border border-slate-500 bg-white px-2">
                    <option value="">Use the default rule</option><option value="yes">Yes, critical</option><option value="no">No, not critical</option></select></p>
                <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100" aria-label={`Save for ${x.name}`}>Save</button>
              </form>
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
