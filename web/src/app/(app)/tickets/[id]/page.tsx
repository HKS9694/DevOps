import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { StatusBadge } from "@/components/badge";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { ACTION_LABEL, APPROVAL_STATUS_LABEL, CATEGORY_LABEL, eventLabel, formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { resolveTicket } from "./actions";

export const metadata: Metadata = { title: "Ticket" };

type Approval = { id: number; action_type: string; status: string; approver_name: string; target_name: string; group_name: string | null; expires_at: string };
type Detail = {
  id: number; category: string; status: string; text: string; created_at: string; resolved_at: string | null;
  requester_name: string | null; approvals: Approval[];
  requester_email?: string; classifier?: string; classifier_confidence?: number | null;
  ai_summary?: string | null; ai_suggested_reply?: string | null; resolution_note?: string | null;
  audit?: { at: string; actor: string; event: string; detail: string }[];
  qa?: { composite: number; response_score: number; response_seconds: number; correctness: string; tone_score: number | null; method: string; rationale: string | null } | null;
};

const NOTICES: Record<string, { text: string; error: boolean }> = {
  resolved: { text: "The ticket was marked as resolved.", error: false },
  conflict: { text: "This ticket can no longer be resolved from here (it may already be resolved, or it is waiting for an approval).", error: true },
  failed: { text: "The ticket could not be resolved. Please try again.", error: true },
};

export default async function TicketPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const id = intId((await params).id);
  if (!id) notFound();
  const { me, tenantId } = await getContext();
  const rights = uiRights(me);
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];

  let t: Detail;
  try {
    t = (await api<Detail>(`/tickets/${id}`, { tenantId, returnTo: `/tickets/${id}` })).data;
  } catch (e) {
    if (e instanceof ApiError && [403, 404].includes(e.status)) notFound(); // never reveal whether it exists
    throw e;
  }
  const canResolve = rights.canResolve && (t.status === "open" || t.status === "escalated");

  return (
    <article aria-labelledby="h">
      <Link href="/tickets" className="inline-flex min-h-11 items-center text-leaf-800 underline">← All tickets</Link>
      <h1 id="h" className="mt-2 flex flex-wrap items-center gap-3 text-2xl font-semibold">
        Ticket #{t.id} <StatusBadge status={t.status} />
      </h1>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <dl className="mt-4 grid max-w-2xl grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        <dt className="font-medium">Category</dt><dd>{CATEGORY_LABEL[t.category] ?? t.category}</dd>
        <dt className="font-medium">Created</dt><dd>{formatDate(t.created_at)}</dd>
        {t.resolved_at && (<><dt className="font-medium">Resolved</dt><dd>{formatDate(t.resolved_at)}</dd></>)}
        {rights.seesAllTickets && t.requester_name && (<><dt className="font-medium">Requested by</dt><dd>{t.requester_name}{t.requester_email ? ` (${t.requester_email})` : ""}</dd></>)}
      </dl>

      <section aria-labelledby="req" className="mt-6">
        <h2 id="req" className="text-lg font-semibold">Request</h2>
        <p className="mt-2 max-w-3xl whitespace-pre-wrap break-words rounded border border-slate-300 bg-white p-4">{t.text}</p>
      </section>

      {t.approvals.length > 0 && (
        <section aria-labelledby="appr" className="mt-6">
          <h2 id="appr" className="text-lg font-semibold">Approvals</h2>
          <ul className="mt-2 space-y-2">
            {t.approvals.map((a) => (
              <li key={a.id} className="max-w-3xl rounded border border-slate-300 bg-white p-3">
                <p className="font-medium">
                  {ACTION_LABEL[a.action_type] ?? a.action_type}{a.group_name ? `: ${a.group_name}` : ""} · {APPROVAL_STATUS_LABEL[a.status] ?? a.status}
                </p>
                <p className="text-sm text-slate-800">
                  For {a.target_name} · decision by {a.approver_name}{a.status === "pending" ? ` · expires ${formatDate(a.expires_at)}` : ""}
                </p>
              </li>
            ))}
          </ul>
        </section>
      )}

      {rights.canSeeAudit && (
        <>
          {(t.ai_summary || t.ai_suggested_reply) && (
            <section aria-labelledby="ai" className="mt-6 max-w-3xl">
              <h2 id="ai" className="text-lg font-semibold">AI assistance <span className="text-sm font-normal text-slate-700">(automatic, for IT staff only; check before use)</span></h2>
              {t.ai_summary && <p className="mt-2"><strong>Summary:</strong> {t.ai_summary}</p>}
              {t.ai_suggested_reply && <p className="mt-1"><strong>Draft reply:</strong> {t.ai_suggested_reply}</p>}
              <p className="mt-1 text-sm text-slate-700">Classified by {t.classifier === "llm" ? "AI" : "rules"}{typeof t.classifier_confidence === "number" ? ` (confidence ${Math.round(t.classifier_confidence * 100)}%)` : ""}.</p>
            </section>
          )}

          {t.resolution_note && (
            <section aria-labelledby="note" className="mt-6 max-w-3xl">
              <h2 id="note" className="text-lg font-semibold">Resolution note</h2>
              <p className="mt-2 whitespace-pre-wrap break-words rounded border border-slate-300 bg-white p-4">{t.resolution_note}</p>
            </section>
          )}

          {t.qa && (
            <section aria-labelledby="qa" className="mt-6 max-w-3xl">
              <h2 id="qa" className="text-lg font-semibold">Quality score <span className="text-sm font-normal text-slate-700">(advisory)</span></h2>
              <p className="mt-2">
                <strong>{t.qa.composite}/100</strong> · time to resolution {Math.round(t.qa.response_seconds / 60)} min (score {t.qa.response_score})
                {t.qa.method === "llm" ? ` · correctness: ${t.qa.correctness}, tone: ${t.qa.tone_score}/5` : " · correctness and tone not assessed"}
              </p>
              {t.qa.rationale && <p className="mt-1 text-sm text-slate-800">{t.qa.rationale}</p>}
            </section>
          )}

          {canResolve && (
            <section aria-labelledby="res" className="mt-6 max-w-3xl">
              <h2 id="res" className="text-lg font-semibold">Resolve this ticket</h2>
              <form action={resolveTicket} className="mt-2">
                <input type="hidden" name="id" value={t.id} />
                <label htmlFor="note-input" className="block font-medium">Resolution note <span className="font-normal text-slate-700">(optional; do not include passwords)</span></label>
                <textarea id="note-input" name="note" rows={4} maxLength={2000} className="mt-1 w-full rounded border border-slate-500 p-3" />
                <button type="submit" className="mt-3 min-h-11 rounded bg-leaf-700 px-5 font-medium text-white hover:bg-leaf-800">Mark as resolved</button>
              </form>
            </section>
          )}

          <section aria-labelledby="audit" className="mt-8">
            <h2 id="audit" className="text-lg font-semibold">Audit trail</h2>
            <ol className="mt-2 divide-y divide-slate-200 rounded border border-slate-300 bg-white">
              {(t.audit ?? []).map((a, i) => (
                <li key={i} className="grid gap-x-4 px-3 py-2 sm:grid-cols-[11rem_1fr]">
                  <time dateTime={a.at} className="text-sm text-slate-800">{formatDate(a.at)}</time>
                  <div>
                    <p className="font-medium">{eventLabel(a.event)} <span className="font-normal text-slate-700">· {a.actor}</span></p>
                    {a.detail && <p className="break-words font-mono text-xs text-slate-700">{a.detail}</p>}
                  </div>
                </li>
              ))}
            </ol>
          </section>
        </>
      )}
    </article>
  );
}
