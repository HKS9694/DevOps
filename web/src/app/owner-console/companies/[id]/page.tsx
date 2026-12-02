import { notFound } from "next/navigation";
import { api, ApiError } from "@/lib/backend";
import { intId } from "@/lib/api-path";
import { resume, setModule, setPlan, suspend } from "../../actions";
import { button, field, OwnerNotice, Pill, when } from "@/components/owner-ui";
import { consoleSlug, href, NEXT_STEPS, PILOT_MODULES, PLANS, type Company } from "@/lib/owner";

export const metadata = { title: "Company" };

export default async function CompanyPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | undefined>> }) {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH)!;
  const id = intId((await params).id);
  if (!id) notFound();
  const sp = await searchParams;
  const here = href(s, `/companies/${id}`);
  let c: Company;
  try {
    c = (await api<Company>(`/owner/companies/${id}`, { returnTo: here })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) notFound();
    throw e;
  }
  const suspended = c.status === "suspended";
  const row = (k: string, v: React.ReactNode) => <div className="flex justify-between gap-4 px-4 py-3"><dt>{k}</dt><dd className="text-right font-medium">{v}</dd></div>;
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="flex flex-wrap items-center gap-3 text-2xl font-semibold">{c.name} <Pill tone={suspended ? "bad" : "ok"}>{c.status}</Pill></h1>
      <OwnerNotice code={sp.notice} here={here} />
      {sp.notice === "created" && (
        <div className="mb-4 max-w-2xl rounded border border-slate-400 bg-white p-4">
          <h2 className="font-semibold">What the administrator does next</h2>
          <ol className="mt-2 list-decimal space-y-1 pl-5">{NEXT_STEPS.map((t) => <li key={t}>{t}</li>)}</ol>
        </div>
      )}
      {suspended && <p className="mb-4 max-w-2xl rounded border border-red-400 bg-red-50 p-3">Suspended {when(c.suspended_at)}: {c.suspended_reason}. Nobody in this company can use the service until you resume it.</p>}

      <div className="grid gap-6 lg:grid-cols-2">
        <div>
          <h2 className="text-lg font-semibold">Company</h2>
          <dl className="mt-2 divide-y divide-slate-200 rounded border border-slate-300 bg-white">
            {row("Contact", c.contact.email ? `${c.contact.name ?? ""} <${c.contact.email}>` : "-")}
            {row("Created", when(c.created_at))}
            {row("Plan", <span className="capitalize">{c.plan}</span>)}
            {row("Products on", c.modules.length ? c.modules.join(", ") : "none")}
            {row("People", `${c.users} (${c.admins} admin${c.admins === 1 ? "" : "s"})`)}
            {row("Chat", c.chat ?? "not connected")}
            {row("Identity provider", c.identity_provider ?? "not connected")}
          </dl>
        </div>
        <div>
          <h2 className="text-lg font-semibold">Health</h2>
          <dl className="mt-2 divide-y divide-slate-200 rounded border border-slate-300 bg-white">
            {c.cloud_connections.length === 0 ? row("Cloud connections", "none") : c.cloud_connections.map((x) => row(`Cloud: ${x.provider}`, `${x.status}${x.reason ? ` (${x.reason})` : ""}`))}
            {row("Last scan", c.last_scan ? `${c.last_scan.status}${c.last_scan.reason ? ` (${c.last_scan.reason})` : ""}, ${when(c.last_scan.at)}` : "never")}
            {row("Scan schedules on", c.scan_schedules_on)}
            {row("Open findings", `${c.open_findings.critical} critical, ${c.open_findings.high} high, ${c.open_findings.medium} medium, ${c.open_findings.low} low`)}
            {row("Waiting for approval", c.pending_approvals)}
            {row("Tickets, last 30 days", c.tickets_30d)}
            {row("Failed notifications", c.notification_failures)}
          </dl>
          <p className="mt-2 text-sm text-slate-800">Counts and codes only. Tickets, findings and people are visible only to the company.</p>
        </div>
      </div>

      <h2 className="mt-8 text-lg font-semibold">Plan and products</h2>
      <form action={setPlan} className="mt-2 flex flex-wrap items-end gap-3">
        <input type="hidden" name="id" value={c.id} />
        <div><label htmlFor="plan" className="block text-sm font-medium">Plan</label><select id="plan" name="plan" defaultValue={c.plan} className={field}>{PLANS.map((p) => <option key={p}>{p}</option>)}</select></div>
        <button type="submit" className={button}>Change plan</button>
      </form>
      <div className="mt-4 space-y-2">
        {PILOT_MODULES.map(([key, label]) => (
          <form key={key} action={setModule} className="flex flex-wrap items-center gap-3">
            <input type="hidden" name="id" value={c.id} /><input type="hidden" name="module" value={key} />
            <label className="inline-flex min-h-11 items-center gap-2"><input type="checkbox" name="enabled" defaultChecked={c.modules.includes(key)} className="size-5" /> {label} (pilot switch, on top of the plan)</label>
            <button type="submit" className={button}>Save</button>
          </form>
        ))}
      </div>

      <h2 className="mt-8 text-lg font-semibold">{suspended ? "Resume" : "Suspend"}</h2>
      {suspended ? (
        <form action={resume} className="mt-2 flex flex-wrap items-end gap-3">
          <input type="hidden" name="id" value={c.id} />
          <div><label htmlFor="rreason" className="block text-sm font-medium">Reason</label><input id="rreason" name="reason" defaultValue="resumed" maxLength={200} className={field} /></div>
          <button type="submit" className={button}>Resume company</button>
        </form>
      ) : (
        <form action={suspend} className="mt-2 max-w-xl space-y-3">
          <input type="hidden" name="id" value={c.id} />
          <p className="text-sm">Suspending stops sign-in, the API, the chat bots, the browser extension, agents and scheduled scans for this company. Nothing is deleted, and resuming restores it.</p>
          <div><label htmlFor="reason" className="block text-sm font-medium">Reason (kept in the audit log)</label><input id="reason" name="reason" required minLength={3} maxLength={200} className={field} /></div>
          <div><label htmlFor="confirm" className="block text-sm font-medium">Type the company name to confirm: <strong>{c.name}</strong></label><input id="confirm" name="confirm" required autoComplete="off" className={field} /></div>
          <button type="submit" className="min-h-11 rounded border border-red-800 bg-white px-4 font-medium text-red-900 hover:bg-red-50">Suspend company</button>
        </form>
      )}
    </section>
  );
}
