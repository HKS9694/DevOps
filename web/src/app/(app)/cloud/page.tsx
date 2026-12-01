import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { SEVERITY_LABEL } from "@/lib/security";
import { CONN_LABEL, cleanCloudFilters, dollars, reasonText, type Connection, type Finding, type Scan, type Summary } from "@/lib/watchdog";
import { acknowledgeFinding, disconnect, saveConnection, scanNow, verifyRole } from "./actions";

export const metadata: Metadata = { title: { absolute: "Cloud Watchdog · EsySecure Watch" } };
const PAGE = 20;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  saved: { text: "Saved. Now create the role in AWS with the template below, then choose “Check role now”.", error: false },
  verified: { text: "Role checked. See the result below.", error: false },
  scan_queued: { text: "Scan started. It can take a few minutes; refresh this page to see the result.", error: false },
  disconnected: { text: "Disconnected. Remember to delete the role in your AWS account too.", error: false },
  acknowledged: { text: "Marked as acknowledged.", error: false },
  bad_input: { text: "Enter your 12-digit AWS account number and the role ARN from the template output.", error: true },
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

  let scans: Scan[] = [], findings: Finding[] = [], total = 0, summary: Summary | null = null;
  if (conn.connected !== undefined && conn.status) {
    scans = (await api<Scan[]>("/security/aws/scans", { returnTo: "/cloud" })).data;
    summary = (await api<Summary>("/security/aws/summary", { returnTo: "/cloud" })).data;
    const res = await api<Finding[]>("/security/aws/findings", { returnTo: "/cloud", query: { category: f.category, severity: f.severity, limit: PAGE, offset: (f.page - 1) * PAGE } });
    findings = res.data;
    total = Number(res.headers.get("X-Total-Count") ?? findings.length);
  }
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.category) p.set("category", f.category);
    if (f.severity) p.set("severity", f.severity);
    if (page > 1) p.set("page", String(page));
    const s = p.toString();
    return s ? `/cloud?${s}` : "/cloud";
  };
  const lastPage = Math.max(1, Math.ceil(total / PAGE));
  const c = conn.status ? conn : null;

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Cloud Watchdog</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        Looks at your AWS account’s configuration and costs through a read-only role and explains problems in plain language, with steps to fix them.
        It never changes anything in your account. Results are advisory, from automated checks, and are not a guarantee or a certification.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Connection</h2>
      <form action={saveConnection} className="mt-2 grid max-w-3xl gap-3 rounded border border-slate-300 bg-white p-4 sm:grid-cols-2">
        <div>
          <label htmlFor="account_id" className="block text-sm font-medium">AWS account number</label>
          <input id="account_id" name="account_id" required inputMode="numeric" maxLength={12} defaultValue={c?.account_id ?? ""} className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
        </div>
        <div>
          <label htmlFor="regions" className="block text-sm font-medium">Regions to check (optional)</label>
          <input id="regions" name="regions" defaultValue={c?.regions.join(", ") ?? ""} placeholder="ap-south-1, us-east-1" className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
        </div>
        <div className="sm:col-span-2">
          <label htmlFor="role_arn" className="block text-sm font-medium">Role ARN</label>
          <input id="role_arn" name="role_arn" required maxLength={600} defaultValue={c?.role_arn ?? ""} placeholder="arn:aws:iam::123456789012:role/it-helpdesk-cloud-watchdog" className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
        </div>
        <div className="sm:col-span-2">
          <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{c ? "Update connection" : "Save connection"}</button>
        </div>
      </form>

      {c && (
        <div className="mt-4 max-w-3xl rounded border border-slate-300 bg-white p-4">
          <h3 className="font-semibold">Set up the read-only role in AWS</h3>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm">
            <li><a href="/cloud/template" className="underline">Download the CloudFormation template</a> and create a stack from it in your AWS console.</li>
            <li>When asked, enter these two values:</li>
          </ol>
          <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
            <dt className="font-medium">TrustedAccountId</dt><dd><code>{c.trust_account_id ?? "not configured"}</code></dd>
            <dt className="font-medium">ExternalId</dt><dd><code className="break-all">{c.external_id}</code></dd>
          </dl>
          <p className="mt-2 text-sm">The external id is unique to your company; it stops anyone else from using our service to reach your account. Then copy the stack’s <code>RoleArn</code> output into the form above.</p>
          <p className="mt-3 flex flex-wrap items-center gap-3">
            <span className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-sm">{CONN_LABEL[c.status]}</span>
            {c.last_checked_at && <span className="text-sm text-slate-700">checked {formatDate(c.last_checked_at)}</span>}
          </p>
          {c.reasons.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
              {c.reasons.map((r) => <li key={r}>{reasonText(r)}</li>)}
            </ul>
          )}
          <div className="mt-3 flex flex-wrap gap-3">
            <form action={verifyRole}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Check role now</button></form>
            {c.status === "connected" && <form action={scanNow}><button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Scan now</button></form>}
            <form action={disconnect}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Disconnect</button></form>
          </div>
        </div>
      )}

      {summary && (
        <>
          <h2 className="mt-8 text-lg font-semibold">Summary</h2>
          <dl className="mt-2 grid max-w-3xl gap-3 sm:grid-cols-4">
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Advisory score</dt><dd className="text-2xl font-semibold">{summary.advisory_score}<span className="text-sm font-normal"> / 100</span></dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">High / medium / low</dt><dd className="text-2xl font-semibold">{summary.open_security.high} / {summary.open_security.medium} / {summary.open_security.low}</dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Cost items</dt><dd className="text-2xl font-semibold">{summary.open_cost}</dd></div>
            <div className="rounded border border-slate-300 bg-white p-3"><dt className="text-sm">Possible monthly saving</dt><dd className="text-2xl font-semibold">{dollars(summary.est_monthly_saving_cents)}</dd></div>
          </dl>
          <p className="mt-2 max-w-3xl text-sm text-slate-700">{summary.note} Savings are rough estimates from list prices.</p>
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
            <p role="status" className="mt-4">{f.category || f.severity ? "No findings match those filters." : "No open findings. Run a scan to check again."}</p>
          ) : (
            <ul className="mt-4 space-y-4">
              {findings.map((x) => (
                <li key={x.id} className="max-w-3xl rounded border border-slate-300 bg-white p-4">
                  <h3 className="text-lg font-semibold">
                    {x.title}{" "}
                    <span className={`ml-2 inline-block rounded border px-2 py-0.5 align-middle text-sm font-medium ${SEV_STYLE[x.severity] ?? ""}`}>{SEVERITY_LABEL[x.severity] ?? x.severity}</span>
                  </h3>
                  <p className="mt-1 break-all text-sm text-slate-800">{x.resource}{x.region ? ` · ${x.region}` : ""} · first seen {formatDate(x.first_seen_at)}</p>
                  <p className="mt-2"><span className="font-medium">Why it matters: </span>{x.why}</p>
                  {x.est_monthly_saving_cents != null && <p className="mt-1">About {dollars(x.est_monthly_saving_cents)} per month (rough estimate).</p>}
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
