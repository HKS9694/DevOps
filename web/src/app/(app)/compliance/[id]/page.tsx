import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { AutoSuggest } from "@/components/auto-suggest";
import { NoPermission } from "@/components/no-permission";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { ANSWER_LABEL, ANSWERS, GAP_LABEL, cleanFramework, formatBytes, type AssessmentDetail } from "@/lib/compliance";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { applySuggestion, archive, clearAnswer, deleteEvidence, saveAnswer, suggest } from "./actions";

export const metadata: Metadata = { title: "Readiness assessment" };

const NOTICES: Record<string, { text: string; error: boolean }> = {
  saved: { text: "Answer saved.", error: false },
  cleared: { text: "Answer cleared.", error: false },
  uploaded: { text: "File uploaded and scanned.", error: false },
  file_deleted: { text: "File deleted.", error: false },
  auto_applied: { text: "Suggested answer saved. You can change it at any time.", error: false },
  archived_ok: { text: "Assessment archived. It is now read-only.", error: false },
  pick_answer: { text: "Choose an answer first.", error: true },
  na_reason: { text: "Say why this does not apply, in the notes box.", error: true },
  bad_answer: { text: "That answer could not be saved.", error: true },
  upload_too_large: { text: "That file is too large (10 MB limit).", error: true },
  upload_type: { text: "Only PDF, PNG, JPEG, Word, Excel and plain text files are accepted.", error: true },
  upload_virus: { text: "That file was rejected by the virus scan and was not stored.", error: true },
  upload_empty: { text: "Choose a non-empty file.", error: true },
  upload_limit: { text: "This question already has the maximum number of files.", error: true },
  upload_unavailable: { text: "Uploads are not available right now (the file scanner or storage is down), so nothing was stored.", error: true },
  upload_failed: { text: "That upload did not work. Please try again.", error: true },
  storage_unavailable: { text: "Storage is not available right now. Nothing was deleted.", error: true },
  archived: { text: "This assessment is archived and cannot be changed.", error: true },
  forbidden: { text: "You are not allowed to do that.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function AssessmentPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCompliance) return <NoPermission what="Readiness assessments are available to company administrators." />;
  const id = intId((await params).id);
  if (!id) notFound();
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  let a: AssessmentDetail;
  try {
    a = (await api<AssessmentDetail>(`/compliance/assessments/${id}`, { returnTo: `/compliance/${id}` })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) notFound();
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="The readiness module is not switched on for your company." />;
    throw e;
  }
  const fwFilter = cleanFramework(sp.fw, a.frameworks);
  const onlyOpen = (Array.isArray(sp.open) ? sp.open[0] : sp.open) === "1";
  const open = a.status === "open";
  const titles = Object.fromEntries(a.domains.flatMap((d) => d.controls.map((c) => [c.id, c.title])));
  const fwName = Object.fromEntries(a.frameworks_info.map((f) => [f.id, f.name]));

  return (
    <section aria-labelledby="h">
      <p className="text-sm"><Link href="/compliance" className="underline">All assessments</Link></p>
      <h1 id="h" className="mt-1 text-2xl font-semibold">Readiness assessment #{a.id}</h1>
      <p className="mt-1 max-w-3xl text-slate-800">{a.disclaimer}</p>
      <p className="mt-1 text-sm text-slate-700">Content {a.pack_version} · started {formatDate(a.created_at)} · {open ? "open" : "archived (read-only)"}</p>
      {a.outdated && <p role="status" className="mt-3 max-w-3xl rounded border border-amber-400 bg-amber-50 px-4 py-3 text-amber-950">The questionnaire content has been updated since you started. Answers to questions that changed are not counted until you review them.</p>}
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-6 text-lg font-semibold">Score</h2>
      <p className="mt-1">Overall readiness (advisory): <strong>{a.overall.percent}%</strong> <span className="text-sm text-slate-700">· {a.overall.answered} answered, {a.overall.unanswered} not answered, {a.overall.not_applicable} not applicable</span></p>
      <h3 className="mt-4 font-semibold">By area</h3>
      <ul className="mt-2 grid max-w-3xl gap-2 sm:grid-cols-2" data-testid="area-scores">
        {a.domains.map((d) => (
          <li key={d.id} className="rounded border border-slate-300 bg-white p-3">
            <p className="font-medium">{d.title}</p>
            <p className="mt-1"><meter min={0} max={100} value={d.score.percent} aria-label={`${d.title} readiness`} className="h-3 w-full" /> <strong>{d.score.percent}%</strong>
              <span className="ml-1 text-sm text-slate-700">· {d.score.answered} of {d.score.applicable} answered</span></p>
          </li>
        ))}
      </ul>
      <ul className="mt-4 grid max-w-3xl gap-3 sm:grid-cols-2">
        {a.frameworks_info.map((f) => (
          <li key={f.id} className="rounded border border-slate-300 bg-white p-3">
            <p className="font-medium">{f.name}</p>
            <p className="text-sm text-slate-700">{f.region}</p>
            <p className="mt-1"><meter min={0} max={100} value={f.score.percent} aria-label={`${f.name} readiness`} className="h-3 w-full" /> <strong>{f.score.percent}%</strong></p>
            {f.review_needed && <p className="mt-1 text-sm text-amber-900">Not yet reviewed by a lawyer; references are unverified placeholders.</p>}
            {Object.entries(f.parameters).filter(([, v]) => v !== null).length > 0 && (
              <p className="mt-1 text-sm text-slate-700">Noted in this content (verify with counsel): {Object.entries(f.parameters).filter(([, v]) => v !== null).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join("; ")}</p>
            )}
          </li>
        ))}
      </ul>
      <p className="mt-3 flex flex-wrap items-center gap-4">
        <a href={`/compliance/${a.id}/report`} className="min-h-11 rounded border border-slate-700 px-4 py-2 font-medium hover:bg-slate-100">Download PDF report</a>
        {open && (
          <form action={archive}>
            <input type="hidden" name="id" value={a.id} />
            <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Archive this assessment</button>
          </form>
        )}
      </p>

      {open && (
        <>
          <h2 className="mt-8 text-lg font-semibold">Suggested answers</h2>
          <AutoSuggest id={a.id} titles={titles} suggestAction={suggest} applyAction={applySuggestion} disabled={!open} />
        </>
      )}

      <h2 className="mt-8 text-lg font-semibold">Biggest gaps</h2>
      {a.gaps.length === 0 ? <p role="status" className="mt-2">No gaps: every applicable question is answered Yes or marked not applicable.</p> : (
        <ol className="mt-2 max-w-3xl list-decimal space-y-2 pl-5">
          {a.gaps.slice(0, 8).map((g) => (
            <li key={g.control_id}>
              <a href={`#c-${g.control_id}`} className="underline">{g.title}</a> <span className="text-sm text-slate-700">· {GAP_LABEL[g.state]} · {g.frameworks.map((f) => fwName[f] ?? f).join(", ")}</span>
              <span className="block text-sm">{g.how}</span>
            </li>
          ))}
        </ol>
      )}

      <h2 className="mt-8 text-lg font-semibold">Questions</h2>
      <form method="get" action={`/compliance/${a.id}`} role="search" aria-label="Filter questions" className="mt-2 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="fw" className="block text-sm font-medium">Framework</label>
          <select id="fw" name="fw" defaultValue={fwFilter} className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
            <option value="">All</option>
            {a.frameworks_info.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
          </select>
        </div>
        <p className="flex min-h-11 items-center gap-2">
          <input id="open" type="checkbox" name="open" value="1" defaultChecked={onlyOpen} className="size-5" />
          <label htmlFor="open">Only questions that are not yet Yes</label>
        </p>
        <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Filter</button>
      </form>

      {a.domains.map((d) => {
        const controls = d.controls.filter((c) => (!fwFilter || c.frameworks.some((f) => f.id === fwFilter)) && (!onlyOpen || c.answer?.value !== "yes"));
        if (controls.length === 0) return null;
        return (
          <div key={d.id} className="mt-6">
            <h3 className="text-base font-semibold">{d.title}</h3>
            <ul className="mt-2 space-y-4">
              {controls.map((c) => (
                <li key={c.id} id={`c-${c.id}`} className="max-w-3xl scroll-mt-4 rounded border border-slate-300 bg-white p-4">
                  <p className="font-medium">{c.title}</p>
                  <p className="mt-1">{c.question}</p>
                  <p className="mt-1 text-sm text-slate-700">
                    {c.frameworks.map((f) => `${fwName[f.id] ?? f.id}${f.ref ? ` (${f.ref})` : ""}`).join(" · ")}
                    {c.review_needed && <span className="ml-2 rounded border border-amber-400 bg-amber-50 px-1.5 text-amber-950">legal review needed</span>}
                  </p>
                  <details className="mt-2 text-sm">
                    <summary className="min-h-8 cursor-pointer font-medium">Why it matters and how to improve<span className="sr-only"> for {c.title}</span></summary>
                    <p className="mt-1"><span className="font-medium">Why: </span>{c.why}</p>
                    <p className="mt-1"><span className="font-medium">How: </span>{c.how}</p>
                    <p className="mt-1"><span className="font-medium">Useful evidence: </span>{c.evidence_hint}</p>
                  </details>
                  {c.needs_review && <p role="status" className="mt-2 rounded border border-amber-400 bg-amber-50 px-3 py-2 text-sm text-amber-950">This question changed after you answered it. Please review and answer again.</p>}
                  {c.answer?.source === "auto" && <p className="mt-2 text-sm">Suggested automatically: {c.answer.source_detail}</p>}
                  <form action={saveAnswer} className="mt-3">
                    <input type="hidden" name="id" value={a.id} />
                    <input type="hidden" name="control" value={c.id} />
                    <fieldset disabled={!open}>
                      <legend className="text-sm font-medium">Your answer<span className="sr-only"> to {c.title}</span></legend>
                      <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
                        {ANSWERS.map((v) => (
                          <span key={v} className="flex min-h-11 items-center gap-2">
                            <input id={`r-${c.id}-${v}`} type="radio" name="value" value={v} defaultChecked={c.answer?.value === v} className="size-5" />
                            <label htmlFor={`r-${c.id}-${v}`}>{ANSWER_LABEL[v]}<span className="sr-only"> for {c.title}</span></label>
                          </span>
                        ))}
                      </div>
                      <label htmlFor={`n-${c.id}`} className="mt-2 block text-sm font-medium">Notes (required if not applicable; do not enter passwords or keys)</label>
                      <textarea id={`n-${c.id}`} name="notes" defaultValue={c.answer?.notes ?? ""} maxLength={1000} rows={2} className="mt-1 w-full rounded border border-slate-500 px-3 py-2" />
                      <button type="submit" className="mt-2 min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Save answer<span className="sr-only"> for {c.title}</span></button>
                    </fieldset>
                  </form>
                  {c.answer && open && (
                    <form action={clearAnswer} className="mt-2">
                      <input type="hidden" name="id" value={a.id} />
                      <input type="hidden" name="control" value={c.id} />
                      <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Clear answer<span className="sr-only"> for {c.title}</span></button>
                    </form>
                  )}
                  <div className="mt-3 border-t border-slate-200 pt-3">
                    <p className="text-sm font-medium">Evidence files</p>
                    {c.evidence.length === 0 ? <p className="text-sm text-slate-700">None yet.</p> : (
                      <ul className="mt-1 space-y-1 text-sm">
                        {c.evidence.map((e) => (
                          <li key={e.id} className="flex flex-wrap items-center gap-3">
                            <a href={`/compliance/files/${e.id}`} className="break-all underline">{e.name}</a>
                            <span className="text-slate-700">{formatBytes(e.size_bytes)} · {formatDate(e.uploaded_at)}</span>
                            {open && (
                              <form action={deleteEvidence}>
                                <input type="hidden" name="id" value={a.id} />
                                <input type="hidden" name="control" value={c.id} />
                                <input type="hidden" name="file" value={e.id} />
                                <button type="submit" className="min-h-11 rounded border border-slate-700 px-3 hover:bg-slate-100">Delete<span className="sr-only"> {e.name}</span></button>
                              </form>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                    {open && (
                      <form action={`/compliance/${a.id}/evidence`} method="post" encType="multipart/form-data" className="mt-2 flex flex-wrap items-end gap-3">
                        <input type="hidden" name="control" value={c.id} />
                        <div>
                          <label htmlFor={`f-${c.id}`} className="block text-sm">Add a file (PDF, image, Word, Excel or text, up to 10 MB)<span className="sr-only"> for {c.title}</span></label>
                          <input id={`f-${c.id}`} type="file" name="file" required className="mt-1 min-h-11 max-w-full text-sm" />
                        </div>
                        <button type="submit" className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Upload<span className="sr-only"> for {c.title}</span></button>
                      </form>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </section>
  );
}
