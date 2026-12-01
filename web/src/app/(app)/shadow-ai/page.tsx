import type { Metadata } from "next";
import { NoPermission } from "@/components/no-permission";
import { ShadowToken } from "@/components/shadow-token";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { ACTION_TEXT, ACTIONS, type ShadowPolicy, type ShadowToken as Token, type ShadowUsage } from "@/lib/shadow";
import { revokeToken, savePolicy } from "./actions";

export const metadata: Metadata = { title: { absolute: "Shadow AI Guard · EsySecure Watch" } };

const NOTICES: Record<string, { text: string; error: boolean }> = {
  saved: { text: "Policy saved.", error: false },
  revoked: { text: "Token revoked. Browsers using it stop sending data and become inactive.", error: false },
  notice_required: { text: "Confirm that your employees have been given the notice before turning the guard on.", error: true },
  keyword_length: { text: "Each keyword must be 2 to 64 characters.", error: true },
  keyword_count: { text: "You can add at most 50 keywords.", error: true },
  threshold: { text: "The email threshold must be a whole number from 2 to 100.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function ShadowAiPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeShadowAi) return <NoPermission what="The Shadow AI Guard is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];

  let p: ShadowPolicy, tokens: Token[], usage: ShadowUsage;
  try {
    p = (await api<ShadowPolicy>("/security/shadow-ai/policy", { returnTo: "/shadow-ai" })).data;
    tokens = (await api<Token[]>("/security/shadow-ai/tokens", { returnTo: "/shadow-ai" })).data;
    usage = (await api<ShadowUsage>("/security/shadow-ai/usage", { returnTo: "/shadow-ai" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="The Shadow AI Guard is not included in your company’s plan. Ask your IT provider about the Pro plan." />;
    throw e;
  }
  const active = tokens.filter((t) => !t.revoked);

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Shadow AI Guard</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        A browser extension that checks, on your computer, what employees are about to send to a short list of AI websites, and warns, masks or blocks sensitive data
        such as card, PAN and Aadhaar numbers, API keys and your own keywords. It reports only which site, which kind of data and what happened. It never sends what was typed.
        This is an advisory control that reduces risk; it is not a guarantee, and a determined person can bypass it.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}
      <p className="mt-4 rounded border border-slate-300 bg-white px-4 py-3" data-testid="state">
        Status: <strong>{p.active ? "Active" : p.enabled ? "Turned on, waiting for the employee notice" : "Off"}</strong>.
        {!p.active && " Until it is active, installed extensions do nothing and collect nothing."}
      </p>

      <h2 className="mt-8 text-lg font-semibold">1. Employee notice</h2>
      <p className="mt-1 max-w-3xl">Employees must be told before this is turned on. Give them this text (or your own lawyer-approved wording) in your usual way, for example your handbook or an email.</p>
      <blockquote className="mt-2 max-w-3xl whitespace-pre-line rounded border-l-4 border-slate-500 bg-white p-3" data-testid="notice-text">{p.notice_text}</blockquote>
      <p className="mt-2 text-sm">Notice version {p.notice_version}. {p.notice_confirmed ? `Confirmed by ${p.notice_confirmed_by} on ${formatDate(p.notice_confirmed_at)}.` : "Not confirmed yet."}</p>

      <form action={savePolicy} className="mt-8 space-y-6">
        <h2 className="text-lg font-semibold">2. Policy</h2>
        {!p.notice_confirmed && (
          <p className="flex items-start gap-2">
            <input id="confirm_notice" type="checkbox" name="confirm_notice" value="yes" className="mt-1 size-5" />
            <label htmlFor="confirm_notice">I confirm our employees have been given this notice.</label>
          </p>
        )}
        <p className="flex items-start gap-2">
          <input id="enabled" type="checkbox" name="enabled" value="yes" defaultChecked={p.enabled} className="mt-1 size-5" />
          <label htmlFor="enabled">Turn the Shadow AI Guard on</label>
        </p>
        <fieldset>
          <legend className="font-medium">AI websites to watch</legend>
          {p.sites.map((s) => (
            <p key={s.id} className="flex items-center gap-2">
              <input id={`site-${s.id}`} type="checkbox" name="site" value={s.id} defaultChecked={s.enabled} className="size-5" />
              <label htmlFor={`site-${s.id}`}>{s.name} <span className="text-sm text-slate-700">({s.hosts.join(", ")})</span></label>
            </p>
          ))}
        </fieldset>
        <div>
          <p className="font-medium">What to do for each kind of data</p>
          <p className="text-sm text-slate-700">Used for any kind you do not set separately.</p>
          <p className="mt-2">
            <label htmlFor="default_action" className="mr-2">Default</label>
            <select id="default_action" name="default_action" defaultValue={p.default_action} className="min-h-11 rounded border border-slate-500 bg-white px-2">
              {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_TEXT[a]}</option>)}
            </select>
          </p>
          {p.rules.map((r) => (
            <p key={r.id} className="mt-2">
              <label htmlFor={`rule_${r.id}`} className="mr-2 inline-block w-56">{r.label}</label>
              <select id={`rule_${r.id}`} name={`rule_${r.id}`} defaultValue={p.rule_actions[r.id] ?? p.default_action} className="min-h-11 rounded border border-slate-500 bg-white px-2">
                {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_TEXT[a]}</option>)}
              </select>
            </p>
          ))}
        </div>
        <p>
          <label htmlFor="bulk_email_threshold" className="block font-medium">Flag a message with this many email addresses or more</label>
          <input id="bulk_email_threshold" name="bulk_email_threshold" type="number" min={2} max={100} defaultValue={p.bulk_email_threshold} className="min-h-11 w-24 rounded border border-slate-500 px-2" />
        </p>
        <p>
          <label htmlFor="keywords" className="block font-medium">Company keywords (one per line, up to 50)</label>
          <span className="block text-sm text-slate-700">For example project code names. Keywords are visible to the browser extension on every enrolled computer.</span>
          <textarea id="keywords" name="keywords" rows={4} defaultValue={p.keywords.join("\n")} className="mt-1 w-full max-w-md rounded border border-slate-500 px-2 py-1" />
        </p>
        <button type="submit" className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">Save policy</button>
      </form>

      <h2 className="mt-10 text-lg font-semibold">3. Install on company computers</h2>
      <p className="mt-1 max-w-3xl">
        Create an enrolment token, then push the extension and the token through your browser management (Microsoft Intune, Google Admin console or a Chrome/Edge policy file).
        The token identifies your company and contains no personal data. You can revoke it at any time.
      </p>
      <div className="mt-3"><ShadowToken /></div>
      <table className="mt-4 w-full max-w-3xl text-left">
        <caption className="sr-only">Enrolment tokens</caption>
        <thead><tr className="border-b border-slate-400"><th className="py-2 pr-4" scope="col">Name</th><th className="pr-4" scope="col">Created</th><th className="pr-4" scope="col">Last used</th><th scope="col"><span className="sr-only">Action</span></th></tr></thead>
        <tbody>
          {active.length === 0 && <tr><td colSpan={4} className="py-3 text-slate-700">No active tokens yet.</td></tr>}
          {active.map((t) => (
            <tr key={t.id} className="border-b border-slate-200">
              <th scope="row" className="py-2 pr-4 font-normal">{t.label}</th>
              <td className="pr-4">{formatDate(t.created_at)}</td>
              <td className="pr-4">{t.last_seen_at ? formatDate(t.last_seen_at) : "Never"}</td>
              <td>
                <form action={revokeToken}>
                  <input type="hidden" name="id" value={t.id} />
                  <button type="submit" className="min-h-11 rounded border border-red-700 px-3 text-red-900 hover:bg-red-50" aria-label={`Revoke token ${t.label}`}>Revoke</button>
                </form>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2 className="mt-10 text-lg font-semibold">4. Usage in the last {usage.days} days</h2>
      <p className="mt-1 max-w-3xl text-slate-800">Totals only. This page never shows who typed what, and no message text is stored anywhere.</p>
      {usage.sites.length === 0 ? <p className="mt-2 text-slate-700">Nothing recorded yet.</p> : (
        <table className="mt-3 w-full max-w-3xl text-left">
          <caption className="sr-only">AI sites in use</caption>
          <thead><tr className="border-b border-slate-400"><th className="py-2 pr-4" scope="col">AI site</th><th className="pr-4" scope="col">People</th><th className="pr-4" scope="col">Days used</th><th scope="col">Sensitive-data hits</th></tr></thead>
          <tbody>{usage.sites.map((s) => (
            <tr key={s.site} className="border-b border-slate-200"><th scope="row" className="py-2 pr-4 font-normal">{s.name}</th><td className="pr-4">{s.people}</td><td className="pr-4">{s.visits}</td><td>{s.rule_hits}</td></tr>
          ))}</tbody>
        </table>
      )}
      {usage.rules.length > 0 && (
        <table className="mt-6 w-full max-w-3xl text-left">
          <caption className="sr-only">What was detected</caption>
          <thead><tr className="border-b border-slate-400"><th className="py-2 pr-4" scope="col">Kind of data</th><th className="pr-4" scope="col">Detected</th><th scope="col">Stopped (blocked or masked)</th></tr></thead>
          <tbody>{usage.rules.map((r) => (
            <tr key={r.rule} className="border-b border-slate-200"><th scope="row" className="py-2 pr-4 font-normal">{r.label}</th><td className="pr-4">{r.count}</td><td>{r.blocked}</td></tr>
          ))}</tbody>
        </table>
      )}
    </section>
  );
}
