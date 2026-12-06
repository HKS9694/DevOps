import { disconnectAzure, saveAzure, scanNow, verifyAzure } from "./actions";
import { formatDate } from "@/lib/labels";
import { GUID, azureCliSteps, azureReasonText, type AzureConnection } from "@/lib/azure";

const AZ_LABEL: Record<string, string> = {
  pending: "Not checked yet",
  connected: "Connected, read-only access confirmed",
  rejected: "Access rejected: a role allows more than reading",
  error: "Could not check the access",
};

export function AzurePanel({ azure }: { azure: AzureConnection }) {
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
