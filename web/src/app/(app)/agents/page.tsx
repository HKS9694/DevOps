import type { Metadata } from "next";
import Link from "next/link";
import { NewAgent, RotateToken } from "@/components/agent-token";
import { NoPermission } from "@/components/no-permission";
import {
  DECISION_STYLE, DECISION_TEXT, REASON_TEXT, RISKS, RISK_STYLE, RULE_TEXT, cleanActionFilters, ruleChoices,
  type AgentAction, type AgentRow, type AgentSummary, type ToolsView,
} from "@/lib/agents";
import { api, ApiError } from "@/lib/backend";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { removeTool, saveTool, updateAgent } from "./actions";

export const metadata: Metadata = { title: { absolute: "AI Agent Firewall · EsySecure Watch" } };
const PAGE = 25;

const NOTICES: Record<string, { text: string; error: boolean }> = {
  agent_saved: { text: "Agent saved.", error: false },
  tool_saved: { text: "Tool rule saved. It applies to the next request.", error: false },
  tool_removed: { text: "Tool rule removed. Agents asking for that tool are now blocked.", error: false },
  bad_name: { text: "Tool names use lowercase letters, digits and _ . : - (up to 64) and start with a letter.", error: true },
  bad_rule: { text: "High and critical tools cannot be set to plain allow: choose needs approval or block.", error: true },
  bad_limit: { text: "Limits are whole numbers from 1 to 100000, or empty for no limit.", error: true },
  duplicate: { text: "An agent with that name already exists.", error: true },
  limit: { text: "You have reached a limit. Remove something you no longer use.", error: true },
  bad_approver: { text: "The approver must be a person in your company.", error: true },
  invalid: { text: "Those values were not accepted.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function AgentsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeAgents) return <NoPermission what="The AI Agent Firewall is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  const f = cleanActionFilters(sp);

  let summary: AgentSummary, agents: AgentRow[], tools: ToolsView, res;
  try {
    summary = (await api<AgentSummary>("/security/agents/summary", { returnTo: "/agents" })).data;
    agents = (await api<AgentRow[]>("/security/agents", { returnTo: "/agents" })).data;
    tools = (await api<ToolsView>("/security/agents/tools", { returnTo: "/agents" })).data;
    res = await api<AgentAction[]>("/security/agents/actions", { returnTo: "/agents", query: { agent_id: f.agent, decision: f.decision, limit: PAGE, offset: (f.page - 1) * PAGE } });
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="The AI Agent Firewall is not included in your company’s plan. Ask your IT provider about the Pro plan." />;
    throw e;
  }
  const log = res.data;
  const total = Number(res.headers.get("X-Total-Count") ?? log.length);
  const lastPage = Math.max(1, Math.ceil(total / PAGE));
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.agent) p.set("agent", f.agent);
    if (f.decision) p.set("decision", f.decision);
    if (page > 1) p.set("page", String(page));
    const q = p.toString();
    return q ? `/agents?${q}` : "/agents";
  };

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">AI Agent Firewall</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        Sits between an AI agent and the tools it can use. Before running a tool the agent asks the firewall, which allows it, asks a person first, or blocks it, and logs every request.
        Unknown tools are blocked. The firewall decides and records; it does not run the tool, so the agent’s own code has to follow the answer. It is an advisory control, not a guarantee.
      </p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>{notice.text}</p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Last 7 days</h2>
      <dl className="mt-2 grid max-w-3xl grid-cols-2 gap-3 sm:grid-cols-5" data-testid="summary">
        {[["Agents", summary.agents], ["Requests", summary.week.requests], ["Allowed", summary.week.allowed], ["Blocked", summary.week.blocked], ["Waiting for approval", summary.waiting_for_approval]].map(([k, v]) => (
          <div key={String(k)} className="rounded border border-slate-300 bg-white p-3"><dd className="text-2xl font-semibold">{v}</dd><dt className="text-sm">{k}</dt></div>
        ))}
      </dl>

      <h2 className="mt-8 text-lg font-semibold">Agents</h2>
      <ul className="mt-2 space-y-4">
        {agents.map((a) => (
          <li key={a.id} id={`a-${a.id}`} className="max-w-4xl rounded border border-slate-300 bg-white p-4">
            <h3 className="font-semibold">{a.name} <span className="ml-1 text-sm font-normal text-slate-700">{a.internal ? "built in" : "external"} · {a.status === "active" ? "active" : "disabled"}</span></h3>
            <p className="mt-1 text-sm">Last 7 days: {a.week.allow} allowed, {a.week.deny} blocked, {a.week.pending_approval} sent for approval · last seen {a.last_seen_at ? formatDate(a.last_seen_at) : "never"}</p>
            {!a.approver_ok && <p className="mt-1 text-sm text-red-900">No usable approver: actions that need approval are blocked until someone other than the person who registered this agent is named.</p>}
            <form action={updateAgent} className="mt-3 flex flex-wrap items-end gap-3">
              <input type="hidden" name="id" value={a.id} />
              <p><label htmlFor={`ap-${a.id}`} className="block text-sm font-medium">Approver (email)</label>
                <input id={`ap-${a.id}`} name="approver_email" type="email" defaultValue={a.approver?.email ?? ""} className="min-h-11 w-72 rounded border border-slate-500 px-2" /></p>
              <p><label htmlFor={`st-${a.id}`} className="block text-sm font-medium">Status</label>
                <select id={`st-${a.id}`} name="status" defaultValue={a.status} className="min-h-11 rounded border border-slate-500 bg-white px-2"><option value="active">Active</option><option value="disabled">Disabled</option></select></p>
              <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100" aria-label={`Save ${a.name}`}>Save</button>
            </form>
            {!a.internal && <div className="mt-3"><RotateToken id={a.id} name={a.name} /></div>}
          </li>
        ))}
      </ul>
      <h3 className="mt-6 font-semibold">Register an agent</h3>
      <div className="mt-2"><NewAgent /></div>

      <h2 id="tools" className="mt-10 text-lg font-semibold">Tool rules</h2>
      <p className="mt-1 max-w-3xl">Every tool an agent may use needs a rule. High and critical tools can only need approval or be blocked. A request influenced by untrusted content (an email, a web page, a ticket) for any tool above low risk needs approval even if the rule says allow.</p>
      {tools.tools.length === 0 ? <p className="mt-2">No tool rules yet, so every request is blocked.</p> : (
        <table className="mt-3 w-full max-w-4xl text-left">
          <caption className="sr-only">Tool rules</caption>
          <thead><tr className="border-b border-slate-400"><th className="py-2 pr-4" scope="col">Tool</th><th className="pr-4" scope="col">Risk</th><th className="pr-4" scope="col">Rule</th><th className="pr-4" scope="col">Limit per hour / day</th><th scope="col"><span className="sr-only">Action</span></th></tr></thead>
          <tbody>{tools.tools.map((t) => (
            <tr key={t.name} className="border-b border-slate-200">
              <th scope="row" className="py-2 pr-4 font-mono font-normal">{t.name}</th>
              <td className="pr-4"><span className={`rounded border px-2 py-0.5 text-xs font-semibold ${RISK_STYLE[t.risk] ?? ""}`}>{t.risk}</span></td>
              <td className="pr-4">{RULE_TEXT[t.effective_rule] ?? t.effective_rule}</td>
              <td className="pr-4">{t.per_hour ?? "-"} / {t.per_day ?? "-"}</td>
              <td><form action={removeTool}><input type="hidden" name="name" value={t.name} /><button type="submit" className="min-h-11 rounded border border-red-700 px-3 text-red-900 hover:bg-red-50" aria-label={`Remove the rule for ${t.name}`}>Remove</button></form></td>
            </tr>))}</tbody>
        </table>
      )}
      <form action={saveTool} className="mt-4 flex max-w-4xl flex-wrap items-end gap-3">
        <p><label htmlFor="tool_name" className="block text-sm font-medium">Tool name</label><input id="tool_name" name="name" required list="suggested-tools" maxLength={64} placeholder="send_bulk_email" className="min-h-11 w-56 rounded border border-slate-500 px-2 font-mono" />
          <datalist id="suggested-tools">{tools.suggested.map((s) => <option key={s.name} value={s.name}>{s.description}</option>)}</datalist></p>
        <p><label htmlFor="tool_risk" className="block text-sm font-medium">Risk</label><select id="tool_risk" name="risk" defaultValue="medium" className="min-h-11 rounded border border-slate-500 bg-white px-2">{RISKS.map((r) => <option key={r} value={r}>{r}</option>)}</select></p>
        <p><label htmlFor="tool_rule" className="block text-sm font-medium">Rule</label><select id="tool_rule" name="rule" defaultValue="approve" className="min-h-11 rounded border border-slate-500 bg-white px-2">{["allow", "approve", "block"].map((r) => <option key={r} value={r}>{RULE_TEXT[r]}</option>)}</select>
          <span className="block text-xs text-slate-700">For high or critical, plain allow is refused ({ruleChoices("high").map((r) => RULE_TEXT[r]).join(" or ")}).</span></p>
        <p><label htmlFor="tool_ph" className="block text-sm font-medium">Per hour</label><input id="tool_ph" name="per_hour" inputMode="numeric" className="min-h-11 w-24 rounded border border-slate-500 px-2" /></p>
        <p><label htmlFor="tool_pd" className="block text-sm font-medium">Per day</label><input id="tool_pd" name="per_day" inputMode="numeric" className="min-h-11 w-24 rounded border border-slate-500 px-2" /></p>
        <p><label htmlFor="tool_desc" className="block text-sm font-medium">What it does</label><input id="tool_desc" name="description" maxLength={200} className="min-h-11 w-64 rounded border border-slate-500 px-2" /></p>
        <button type="submit" className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">Save rule</button>
      </form>

      <h2 className="mt-10 text-lg font-semibold">Action log</h2>
      <p className="mt-1 max-w-3xl text-sm">Every request, kept 180 days, append-only. It holds a short redacted note at most, never what the agent read or typed.</p>
      <form method="get" className="mt-2 flex flex-wrap items-end gap-3">
        <p><label htmlFor="f_agent" className="block text-sm font-medium">Agent</label>
          <select id="f_agent" name="agent" defaultValue={f.agent} className="min-h-11 rounded border border-slate-500 bg-white px-2"><option value="">All</option>{agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></p>
        <p><label htmlFor="f_decision" className="block text-sm font-medium">Outcome</label>
          <select id="f_decision" name="decision" defaultValue={f.decision} className="min-h-11 rounded border border-slate-500 bg-white px-2"><option value="">Any</option>{Object.entries(DECISION_TEXT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 bg-white px-5 font-medium hover:bg-slate-100">Filter</button>
      </form>
      {log.length === 0 ? <p className="mt-3">Nothing logged yet.</p> : (
        <table className="mt-3 w-full max-w-5xl text-left">
          <caption className="sr-only">Agent requests</caption>
          <thead><tr className="border-b border-slate-400"><th className="py-2 pr-4" scope="col">When</th><th className="pr-4" scope="col">Agent</th><th className="pr-4" scope="col">Tool</th><th className="pr-4" scope="col">Outcome</th><th scope="col">Why</th></tr></thead>
          <tbody>{log.map((x) => (
            <tr key={x.id} className="border-b border-slate-200 align-top">
              <td className="py-2 pr-4 text-sm">{formatDate(x.at)}</td><td className="pr-4">{x.agent}</td><td className="pr-4 font-mono text-sm">{x.tool}</td>
              <td className="pr-4"><span className={`rounded border px-2 py-0.5 text-xs font-semibold ${DECISION_STYLE[x.decision] ?? ""}`}>{DECISION_TEXT[x.decision] ?? x.decision}</span></td>
              <td className="text-sm">{REASON_TEXT[x.reason] ?? x.reason}{x.untrusted ? " (untrusted input)" : ""}{x.summary ? ` · ${x.summary}` : ""}</td>
            </tr>))}</tbody>
        </table>
      )}
      <nav aria-label="Pages" className="mt-4 flex items-center gap-3">
        {f.page > 1 && <Link href={link(f.page - 1)} className="underline">Previous</Link>}
        <span>Page {f.page} of {lastPage}</span>
        {f.page < lastPage && <Link href={link(f.page + 1)} className="underline">Next</Link>}
      </nav>
    </section>
  );
}
