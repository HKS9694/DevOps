import { AutoCheck } from "@/components/cloud-auto-check";
import { RegionPicker } from "@/components/region-picker";
import { disconnect, saveConnection, scanNow, verifyRole } from "./actions";
import { formatDate } from "@/lib/labels";
import { CONN_LABEL, reasonText, type Connection } from "@/lib/watchdog";

const input = "mt-1 min-h-11 w-full rounded border border-slate-500 bg-white px-3";
const card = "rounded border border-slate-300 bg-white p-5";

/** Connect an AWS account: account number and regions, then the role (one prefilled click), then the automatic check. */
export function AwsPanel({ conn }: { conn: Connection }) {
  const c = conn.status ? conn : null;
  if (conn.available === false) {
    return <p className={`${card} text-sm`}>Connecting AWS is not available yet on this service. Please contact your IT provider or support.</p>;
  }
  return (
    <div className="space-y-4">
      <form action={saveConnection} className={card}>
        <h3 className="font-semibold">1. Your AWS account</h3>
        <p className="mt-1 text-sm text-slate-700">Which account to look at, and in which regions.</p>
        <div className="mt-3 max-w-sm">
          <label htmlFor="account_id" className="block text-sm font-medium">AWS account number</label>
          <input id="account_id" name="account_id" required inputMode="numeric" maxLength={12} defaultValue={c?.account_id ?? ""} placeholder="12 digits" className={input} />
        </div>
        <div className="mt-4"><RegionPicker selected={c?.regions ?? []} /></div>
        <details className="mt-4 text-sm">
          <summary className="min-h-11 cursor-pointer py-2 font-medium">Advanced</summary>
          <div className="mt-1">
            <label htmlFor="role_arn" className="block font-medium">Role ARN (only if you named the role yourself)</label>
            <input id="role_arn" name="role_arn" maxLength={600} defaultValue={c?.role_arn ?? ""} placeholder={`arn:aws:iam::123456789012:role/${c?.role_name ?? conn.role_name ?? "EsySecureWatch-ReadOnly"}`} className={input} />
            <p className="mt-1 text-slate-700">Leave this empty: we work it out from your account number.</p>
          </div>
        </details>
        <div className="mt-4">
          <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{c ? "Update connection" : "Save connection"}</button>
        </div>
      </form>

      {c && (
        <div className={card}>
          <h3 className="font-semibold">2. Create the read-only role in AWS</h3>
          {c.launch_url ? (
            <>
              <p className="mt-1 text-sm">One click opens your AWS console with everything filled in. Tick the box that says it creates an IAM role, then choose <strong>Create stack</strong>.</p>
              <p className="mt-3"><a href={c.launch_url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Launch stack in AWS<span className="sr-only"> (opens in a new tab)</span></a></p>
            </>
          ) : (
            <p className="mt-1 text-sm">Download the template below and create a stack from it in your AWS console (see “Other ways to create the role”).</p>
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

          <h3 className="mt-6 font-semibold">3. We look for it</h3>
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
            <p className="mt-2 text-sm">Connected. Standard scans are switched on (see Scan schedule below); you can change them.</p>
          ) : c.status !== "rejected" && <AutoCheck />}
          <div className="mt-3 flex flex-wrap gap-3">
            <form action={verifyRole}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Check role now</button></form>
            {c.status === "connected" && <form action={scanNow}><button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Scan now</button></form>}
            <form action={disconnect}><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Disconnect</button></form>
          </div>
        </div>
      )}
    </div>
  );
}
