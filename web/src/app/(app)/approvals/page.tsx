import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api } from "@/lib/backend";
import { describeRequest, needsConfirmation, type Pending } from "@/lib/approvals";
import { ACTION_LABEL, excerpt, formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { decide } from "./actions";

export const metadata: Metadata = { title: "Approvals" };

const NOTICES: Record<string, { text: string; error: boolean }> = {
  approved: { text: "Approved. The change is being applied and the requester will be told.", error: false },
  rejected: { text: "Rejected. The request was passed to the IT team.", error: false },
  stale: { text: "That request has already been decided or has expired, so nothing was changed.", error: true },
  forbidden: { text: "You are not allowed to decide that request.", error: true },
  confirm: { text: "Please tick the confirmation box before approving this request.", error: true },
  failed: { text: "The decision could not be saved. Please try again.", error: true },
};

export default async function ApprovalsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canApprove) return <NoPermission what="Approvals are decided by the people named as approvers. IT staff do not approve requests." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  const pending = (await api<Pending[]>("/actions/pending", { returnTo: "/approvals" })).data;

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Approvals</h1>
      <p className="mt-1 text-slate-800">Requests that are waiting for your decision.</p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}
      {pending.length === 0 ? (
        <p role="status" className="mt-6">No requests are waiting for you.</p>
      ) : (
        <ul className="mt-4 space-y-4">
          {pending.map((p) => (
            <li key={p.id} className="max-w-3xl rounded border border-slate-300 bg-white p-4">
              <h2 className="text-lg font-semibold">{ACTION_LABEL[p.action_type] ?? p.action_type}</h2>
              <p className="mt-1">{describeRequest(p)}</p>
              <p className="mt-2 break-words text-sm text-slate-800">
                {p.ticket_id === null
                  ? <>{excerpt(p.ticket_text, 160)} · decide by {formatDate(p.expires_at)}</>
                  : <>Ticket <Link href={`/tickets/${p.ticket_id}`} className="underline">#{p.ticket_id}</Link>: “{excerpt(p.ticket_text, 140)}” · decide by {formatDate(p.expires_at)}</>}
              </p>
              <form action={decide} className="mt-3">
                <input type="hidden" name="id" value={p.id} />
                {needsConfirmation(p.action_type) && (
                  <p className="mb-3 flex items-start gap-2 rounded border border-amber-400 bg-amber-50 p-3 text-amber-950">
                    <input id={`c-${p.id}`} type="checkbox" name="confirm" value="yes" required className="mt-1 size-5" />
                    <label htmlFor={`c-${p.id}`}>I understand that approving locks this person out of their account.</label>
                  </p>
                )}
                <div className="flex flex-wrap gap-3">
                  <button type="submit" name="decision" value="approve" className="min-h-11 rounded bg-green-800 px-5 font-medium text-white hover:bg-green-900">
                    Approve<span className="sr-only"> request {p.id}</span>
                  </button>
                  <button type="submit" name="decision" value="reject" formNoValidate className="min-h-11 rounded border border-slate-700 px-5 font-medium hover:bg-slate-100">
                    Reject<span className="sr-only"> request {p.id}</span>
                  </button>
                </div>
              </form>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
