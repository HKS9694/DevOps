import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { DOMAIN_STATUS_LABEL, SEVERITY_LABEL, SEVERITY_OPTIONS, cleanSecurityFilters, type Domain, type Exposure, type LeakSettings } from "@/lib/security";
import { acknowledge, addDomain, removeDomain, renewDomain, saveSettings, verifyDomain } from "./actions";

export const metadata: Metadata = { title: { absolute: "Leaked passwords · EsySecure Watch" } };
const PAGE = 25;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  added: { text: "Domain added. Publish the DNS record shown below, then choose “Check now”.", error: false },
  verified: { text: "Domain verified. Staff addresses on it are now included in the daily check.", error: false },
  removed: { text: "Domain removed. It is no longer checked.", error: false },
  acknowledged: { text: "Marked as acknowledged.", error: false },
  saved: { text: "Settings saved.", error: false },
  duplicate: { text: "That domain has already been added (or the limit is reached).", error: true },
  bad_domain: { text: "Enter your company’s public domain, for example example.com.", error: true },
  no_record: { text: "We could not find the DNS record yet. DNS changes can take a while; try again shortly.", error: true },
  wait: { text: "Please wait a moment before checking again.", error: true },
  dns_down: { text: "DNS could not be reached. Please try again later.", error: true },
  token_expired: { text: "The verification record has expired (they are valid for a week). Choose “Get a new record”, publish it, then check again.", error: true },
  renewed: { text: "A new record was created. Publish it at your domain provider, then choose “Check now”.", error: false },
  taken: { text: "That domain is already verified by another company.", error: true },
  bad_settings: { text: "Those settings are not allowed together.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

const SEVERITY_STYLE: Record<string, string> = {
  high: "bg-red-100 text-red-950 border-red-300",
  medium: "bg-amber-100 text-amber-950 border-amber-400",
  low: "bg-slate-100 text-slate-900 border-slate-300",
};

export default async function SecurityPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeSecurity) return <NoPermission what="Security alerts are available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  const f = cleanSecurityFilters(sp);

  let domains: Domain[], settings: LeakSettings, exposures: Exposure[], total: number;
  try {
    domains = (await api<Domain[]>("/security/domains", { returnTo: "/security" })).data;
    settings = (await api<LeakSettings>("/security/settings", { returnTo: "/security" })).data;
    const res = await api<Exposure[]>("/security/exposures", {
      returnTo: "/security",
      query: { severity: f.severity, status: f.status, limit: PAGE, offset: (f.page - 1) * PAGE },
    });
    exposures = res.data;
    total = Number(res.headers.get("X-Total-Count") ?? exposures.length);
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="Leaked-password alerts are not switched on for your company. Ask your IT provider to enable them." />;
    throw e;
  }
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.severity) p.set("severity", f.severity);
    if (f.status) p.set("status", f.status);
    if (page > 1) p.set("page", String(page));
    const s = p.toString();
    return s ? `/security?${s}` : "/security";
  };
  const lastPage = Math.max(1, Math.ceil(total / PAGE));

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Leaked password alerts</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        We check your verified company domains against a licensed database of publicly reported data breaches and alert you when a staff address appears.
        This is advisory readiness information, not a guarantee. We never see or store the leaked passwords themselves.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Company domains</h2>
      {domains.length === 0 && <p role="status" className="mt-2">No domains yet. Add the domain your staff use for email.</p>}
      {domains.length > 0 && <ul className="mt-2 max-w-3xl space-y-3">
        {domains.map((d) => (
          <li key={d.id} className="rounded border border-slate-300 bg-white p-4">
            <p className="font-medium break-all">{d.domain} <span className="ml-2 rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-sm font-normal">{DOMAIN_STATUS_LABEL[d.status] ?? d.status}</span></p>
            {d.status !== "verified" && d.dns && (
              <div className="mt-2 text-sm">
                <p>Add this DNS record at your domain provider to prove you own the domain:</p>
                {d.token_expired ? <p role="alert" className="mt-1 font-medium text-red-900">This record has expired. Get a new one below.</p>
                  : d.token_expires_at ? <p className="mt-1 text-slate-700">Valid until {formatDate(d.token_expires_at)}.</p> : null}
                <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                  <dt className="font-medium">Type</dt><dd>{d.dns.record_type}</dd>
                  <dt className="font-medium">Name</dt><dd><code className="break-all">{d.dns.record_name}</code></dd>
                  <dt className="font-medium">Value</dt><dd><code className="break-all">{d.dns.record_value}</code></dd>
                </dl>
              </div>
            )}
            <div className="mt-3 flex flex-wrap gap-3">
              {d.status !== "verified" && d.token_expired && (
                <form action={renewDomain}>
                  <input type="hidden" name="id" value={d.id} />
                  <button type="submit" className="min-h-11 rounded bg-leaf-700 px-4 font-medium text-white hover:bg-leaf-800">Get a new record<span className="sr-only"> for {d.domain}</span></button>
                </form>
              )}
              {d.status !== "verified" && !d.token_expired && (
                <form action={verifyDomain}>
                  <input type="hidden" name="id" value={d.id} />
                  <button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Check now<span className="sr-only"> for {d.domain}</span></button>
                </form>
              )}
              <form action={removeDomain}>
                <input type="hidden" name="id" value={d.id} />
                <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Remove<span className="sr-only"> {d.domain}</span></button>
              </form>
            </div>
          </li>
        ))}
      </ul>}
      <form action={addDomain} className="mt-3 flex max-w-3xl flex-wrap items-end gap-3">
        <div>
          <label htmlFor="domain" className="block text-sm font-medium">Add a domain</label>
          <input id="domain" name="domain" required maxLength={253} placeholder="example.com" className="mt-1 min-h-11 w-64 max-w-full rounded border border-slate-500 px-3" />
        </div>
        <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Add domain</button>
      </form>

      <h2 className="mt-8 text-lg font-semibold">What happens when we find something</h2>
      <form action={saveSettings} className="mt-2 max-w-3xl space-y-3 rounded border border-slate-300 bg-white p-4">
        <p className="text-sm text-slate-800">IT staff and company admins are always alerted. These extra steps are off unless you turn them on.</p>
        <p className="flex items-start gap-2">
          <input id="notify_users" type="checkbox" name="notify_users" value="yes" defaultChecked={settings.notify_users} className="mt-1 size-5" />
          <label htmlFor="notify_users">Also tell the affected employee (they get a message and a ticket).</label>
        </p>
        <p className="flex items-start gap-2">
          <input id="auto_reset" type="checkbox" name="auto_reset" value="yes" defaultChecked={settings.auto_reset} className="mt-1 size-5" />
          <label htmlFor="auto_reset">For breaches that exposed passwords, ask the employee’s manager to approve a password reset. Nothing changes until they approve.</label>
        </p>
        <p className="flex items-start gap-2">
          <input id="revoke_sessions" type="checkbox" name="revoke_sessions" value="yes" defaultChecked={settings.revoke_sessions} className="mt-1 size-5" />
          <label htmlFor="revoke_sessions">When a reset is approved, also sign the employee out of all sessions. Needs an extra permission on your Microsoft 365 / Google connection.</label>
        </p>
        <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Save settings</button>
      </form>

      <h2 className="mt-8 text-lg font-semibold">Exposures</h2>
      <form method="get" action="/security" role="search" aria-label="Filter exposures" className="mt-2 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="severity" className="block text-sm font-medium">Severity</label>
          <select id="severity" name="severity" defaultValue={f.severity} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            <option value="">Any</option>
            {SEVERITY_OPTIONS.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="status" className="block text-sm font-medium">Status</label>
          <select id="status" name="status" defaultValue={f.status} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            <option value="">Any</option>
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
          </select>
        </div>
        <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Filter</button>
      </form>
      {exposures.length === 0 ? (
        <p role="status" className="mt-4">{f.severity || f.status ? "No exposures match those filters." : "No exposures found."}</p>
      ) : (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[40rem] border-collapse bg-white text-left">
            <caption className="sr-only">Staff addresses found in known data breaches</caption>
            <thead>
              <tr className="border-b border-slate-300">
                <th scope="col" className="px-3 py-2">Address</th>
                <th scope="col" className="px-3 py-2">Breach</th>
                <th scope="col" className="px-3 py-2">Exposed</th>
                <th scope="col" className="px-3 py-2">Severity</th>
                <th scope="col" className="px-3 py-2">Status</th>
              </tr>
            </thead>
            <tbody>
              {exposures.map((e) => (
                <tr key={e.id} className="border-b border-slate-200 align-top">
                  <td className="px-3 py-2 break-all">{e.email}</td>
                  <td className="px-3 py-2">{e.breach}<span className="block text-sm text-slate-700">{e.breach_date ?? "date unknown"} · found {formatDate(e.first_seen_at)}</span></td>
                  <td className="px-3 py-2 text-sm">{e.data_classes.join(", ") || "–"}</td>
                  <td className="px-3 py-2"><span className={`inline-block rounded border px-2 py-0.5 text-sm font-medium ${SEVERITY_STYLE[e.severity] ?? ""}`}>{SEVERITY_LABEL[e.severity] ?? e.severity}</span></td>
                  <td className="px-3 py-2">
                    {e.status === "acknowledged" ? "Acknowledged" : (
                      <form action={acknowledge}>
                        <input type="hidden" name="id" value={e.id} />
                        <button type="submit" className="min-h-11 rounded border border-slate-700 px-3 font-medium hover:bg-slate-100">Acknowledge<span className="sr-only"> {e.breach} for {e.email}</span></button>
                      </form>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {lastPage > 1 && (
        <nav aria-label="Pages" className="mt-4 flex items-center gap-4">
          {f.page > 1 && <Link href={link(f.page - 1)} className="underline">Previous</Link>}
          <span>Page {f.page} of {lastPage}</span>
          {f.page < lastPage && <Link href={link(f.page + 1)} className="underline">Next</Link>}
        </nav>
      )}
    </section>
  );
}
