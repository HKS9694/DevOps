"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { ANSWERS, CONTROL_ID, type Suggestion } from "@/lib/compliance";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

async function ctx(formData: FormData) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCompliance) redirect("/compliance");
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/compliance");
  return id;
}

async function run(id: number, fn: () => Promise<unknown>, ok: string, errors: Record<number, string> = {}, anchor = "") {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = errors[e.status] ?? (e.status === 403 || e.status === 404 ? "forbidden" : e.status === 409 ? "archived" : "failed");
  }
  redirect(`/compliance/${id}?notice=${notice}${anchor}`);
}

function control(formData: FormData): string {
  const c = String(formData.get("control") ?? "");
  if (!CONTROL_ID.test(c)) redirect("/compliance");
  return c;
}

export async function saveAnswer(formData: FormData) {
  const id = await ctx(formData);
  const c = control(formData);
  const value = String(formData.get("value") ?? "");
  const notes = String(formData.get("notes") ?? "").slice(0, 1000);
  const anchor = `#c-${c}`;
  if (!(ANSWERS as readonly string[]).includes(value)) redirect(`/compliance/${id}?notice=pick_answer${anchor}`);
  await run(id, () => api(`/compliance/assessments/${id}/answers/${c}`, { method: "PUT", body: { value, notes }, returnTo: `/compliance/${id}` }),
    "saved", { 422: value === "na" ? "na_reason" : "bad_answer" }, anchor);
}

export async function clearAnswer(formData: FormData) {
  const id = await ctx(formData);
  const c = control(formData);
  await run(id, () => api(`/compliance/assessments/${id}/answers/${c}`, { method: "DELETE", returnTo: `/compliance/${id}` }), "cleared", { 404: "cleared" }, `#c-${c}`);
}

export async function deleteEvidence(formData: FormData) {
  const id = await ctx(formData);
  const file = intId(String(formData.get("file") ?? ""));
  const c = control(formData);
  if (!file) redirect(`/compliance/${id}`);
  await run(id, () => api(`/compliance/evidence/${file}`, { method: "DELETE", returnTo: `/compliance/${id}` }), "file_deleted", { 502: "storage_unavailable" }, `#c-${c}`);
}

export async function archive(formData: FormData) {
  const id = await ctx(formData);
  await run(id, () => api(`/compliance/assessments/${id}/archive`, { method: "POST", returnTo: `/compliance/${id}` }), "archived_ok");
}

export type SuggestState = { status: "idle" } | { status: "done"; suggestions: Suggestion[] } | { status: "error" };

/** Looks at your connected systems (read-only) and proposes answers. Nothing is saved here. */
export async function suggest(_prev: SuggestState, formData: FormData): Promise<SuggestState> {
  const id = await ctx(formData);
  try {
    const { data } = await api<{ suggestions: Suggestion[] }>(`/compliance/assessments/${id}/auto-suggest`, { method: "POST", returnTo: `/compliance/${id}` });
    return { status: "done", suggestions: data.suggestions };
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    return { status: "error" };
  }
}

/** Accepts one suggestion. Only the control is sent: the backend recomputes the value itself. */
export async function applySuggestion(formData: FormData) {
  const id = await ctx(formData);
  const c = control(formData);
  await run(id, () => api(`/compliance/assessments/${id}/auto-apply`, { method: "POST", body: { control_ids: [c] }, returnTo: `/compliance/${id}` }),
    "auto_applied", { 409: "archived" }, `#c-${c}`);
}
