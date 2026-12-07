import type { Metadata } from "next";
import { AutoSubmitSelect } from "@/components/auto-submit-select";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { KIND_HINT, reasonText, ruleSummary, type Delivery, type Destination, type DestinationList } from "@/lib/alerts";
import { Panel } from "../cloud/accordion";
import { removeDestination, setEnabled, testDestination } from "./actions";
import { DestinationForm } from "./destination-form";

export const metadata: Metadata = { title: { absolute: "Alerts · EsySecure Watch" } };
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

const NOTICES: Record<string, { text: string; error: boolean }> = {
  added: { text: "Destination added. Use “Send test” to check that it works.", error: false },
  changed: { text: "Changes saved.", error: false },
  paused: { text: "Paused. Nothing is sent there until you resume it; alerts that come in meanwhile wait.", error: false },
  resumed: { text: "Resumed.", error: false },
  removed: { text: "Destination removed.", error: false },
  test_ok: { text: "Test sent. Check the channel or the ticket tool.", error: false },
  test_failed: { text: "The test did not go through.", error: true },
  invalid: { text: "Those values were not accepted.", error: true },
  limit: { text: "You have reached the limit of destinations. Remove one you no longer use.", error: true },
  wait: { text: "Please wait a moment before testing again.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function AlertsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeAlerts) return <NoPermission what="Alerts are available to company administrators." />;
  const sp = await searchParams;
  const code = one(sp.notice) ?? "";
  const notice = NOTICES[code];
  const rawMsg = (one(sp.msg) ?? "").slice(0, 160);
  const msg = rawMsg ? rawMsg[0]!.toUpperCase() + rawMsg.slice(1) : "";
  const reason = reasonText(one(sp.reason) ?? "");
  const ref = (one(sp.ref) ?? "").slice(0, 80);

  let list: DestinationList;
  try {
    list = (await api<DestinationList>("/security/alerts/destinations", { returnTo: "/alerts" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="EsySecure Watch is not switched on for your company. Ask your IT provider to enable it." />;
    throw e;
  }
  const history = new Map<number, Delivery[]>();
  for (const d of list.destinations) history.set(d.id, (await api<Delivery[]>(`/security/alerts/destinations/${d.id}/deliveries`, { returnTo: "/alerts" })).data.slice(0, 8));

  const asked = list.kinds.find((k) => k.key === one(sp.add));
  const kind = asked ?? list.kinds[0]!;
  const addOpen = list.destinations.length === 0 || asked !== undefined || code === "invalid" || code === "limit";
  const full = list.destinations.length >= list.max;

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Alerts</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        Send the findings you choose to the tools your team already uses: a ticket in Jira, ServiceNow or Zoho Desk, a message in Slack or Teams, or a signed message to your own address.
        Each destination has its own rule for which areas and how severe. Messages contain the title, the area and a link back here, never passwords or keys. Alerts are advisory.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 max-w-4xl rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}{msg ? ` ${msg}${msg.endsWith(".") ? "" : "."}` : ""}{reason ? ` ${reason}` : ""}{ref ? ` Reference: ${ref}.` : ""}
        </p>
      )}

      <h2 className="mt-8 text-xl font-semibold">Your destinations</h2>
      {list.destinations.length === 0 ? (
        <p className="mt-2 max-w-3xl rounded border border-slate-300 bg-white p-4">Nothing set up yet. Until you add a destination, alerts go by email to your administrators only.</p>
      ) : (
        <ul className="mt-3 grid max-w-4xl gap-4">
          {list.destinations.map((d: Destination) => (
            <li key={d.id} data-testid={`dest-${d.id}`} className="rounded border border-slate-300 bg-white p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="text-lg font-semibold">{d.name}</h3>
                  <p className="text-sm text-slate-800">{d.kind_label} · {ruleSummary(d)}</p>
                </div>
                <span className={`rounded border px-2 py-0.5 text-sm ${d.enabled ? "border-green-400 bg-green-50 text-green-950" : "border-slate-300 bg-slate-100 text-slate-900"}`}>{d.enabled ? "Active" : "Paused"}</span>
              </div>
              {d.last_error ? (
                <p className="mt-2 text-sm text-red-900">Last delivery failed: {reasonText(d.last_error)}</p>
              ) : d.last_ok_at ? (
                <p className="mt-2 text-sm text-slate-800">Last delivered {formatDate(d.last_ok_at)}.</p>
              ) : (
                <p className="mt-2 text-sm text-slate-800">Nothing delivered yet.</p>
              )}
              <div className="mt-3 flex flex-wrap gap-3">
                <form action={testDestination}><input type="hidden" name="id" value={d.id} /><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Send test</button></form>
                <form action={setEnabled}><input type="hidden" name="id" value={d.id} /><input type="hidden" name="enabled" value={d.enabled ? "0" : "1"} />
                  <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">{d.enabled ? "Pause" : "Resume"}</button></form>
                <form action={removeDestination}><input type="hidden" name="id" value={d.id} /><button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Remove</button></form>
              </div>
              <details className="mt-3">
                <summary className="min-h-11 cursor-pointer py-2 text-sm font-medium">Change settings</summary>
                <div className="mt-2"><DestinationForm kind={list.kinds.find((k) => k.key === d.kind)!} list={list} dest={d} idPrefix={`d${d.id}`} /></div>
              </details>
              <details className="mt-1">
                <summary className="min-h-11 cursor-pointer py-2 text-sm font-medium">Recent deliveries</summary>
                {history.get(d.id)!.length === 0 ? <p className="mt-1 text-sm">None yet.</p> : (
                  <ul className="mt-1 space-y-1 text-sm">
                    {history.get(d.id)!.map((h) => (
                      <li key={h.id}>
                        {formatDate(h.created_at)} · {h.mode === "test" ? "Test" : h.title ?? "Finding"} ·{" "}
                        <strong>{h.status === "sent" ? "Delivered" : h.status === "failed" ? "Failed" : "Waiting"}</strong>
                        {h.external_ref ? ` · ${h.external_ref}` : ""}{h.reason ? ` · ${reasonText(h.reason)}` : ""}
                      </li>
                    ))}
                  </ul>
                )}
              </details>
            </li>
          ))}
        </ul>
      )}

      <div className="mt-8 max-w-4xl">
        <Panel id="add" title="Add a destination" summary={full ? `You have ${list.max} destinations, the most allowed` : KIND_HINT[kind.group] ?? ""} open={addOpen && !full}>
          <form method="get" action="/alerts" className="mb-4 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor="add-kind" className="block text-sm font-medium">Where should alerts go?</label>
              <AutoSubmitSelect id="add-kind" name="add" defaultValue={kind.key} label="Where should alerts go?" className="mt-1 min-h-11 rounded border border-slate-500 px-3">
                {list.kinds.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}
              </AutoSubmitSelect>
            </div>
            <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Show fields</button>
          </form>
          <DestinationForm kind={kind} list={list} idPrefix="new" />
        </Panel>
      </div>
    </section>
  );
}
