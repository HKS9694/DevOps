"use server";
import { redirect } from "next/navigation";
import { api, ApiError } from "@/lib/backend";
import { intId } from "@/lib/api-path";
import { cleanText, confirmMatches, consoleSlug, href, PILOT_MODULES, PLANS, type Company } from "@/lib/owner";

function slug(): string {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH);
  if (!s) redirect("/");
  return s;
}

async function run(fn: () => Promise<unknown>, ok: string, back: string, errors: Record<number, string> = {}) {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    if (e.status === 401 && e.code === "reauth_required") notice = "reauth";
    else notice = errors[e.status] ?? "failed";
  }
  redirect(`${back}${back.includes("?") ? "&" : "?"}notice=${notice}`);
}

export async function onboard(formData: FormData) {
  const s = slug();
  const plan = cleanText(formData.get("plan"), 10);
  const body = { name: cleanText(formData.get("name"), 200), admin_email: cleanText(formData.get("admin_email"), 320), admin_name: cleanText(formData.get("admin_name"), 200) || "Admin", plan };
  if (body.name.length < 2 || !body.admin_email.includes("@") || !(PLANS as readonly string[]).includes(plan)) redirect(`${href(s, "/new")}?notice=bad_input`);
  let id: number;
  try {
    id = (await api<Company>("/owner/companies", { method: "POST", body, returnTo: href(s, "/new") })).data.id;
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    const notice = e.status === 401 && e.code === "reauth_required" ? "reauth" : e.status === 422 ? "bad_input" : "failed";
    redirect(`${href(s, "/new")}?notice=${notice}`);
  }
  redirect(`${href(s, `/companies/${id}`)}?notice=created`);
}

export async function setPlan(formData: FormData) {
  const s = slug();
  const id = intId(String(formData.get("id") ?? ""));
  const plan = cleanText(formData.get("plan"), 10);
  if (!id || !(PLANS as readonly string[]).includes(plan)) redirect(href(s, "/companies"));
  const back = href(s, `/companies/${id}`);
  await run(() => api(`/owner/companies/${id}/plan`, { method: "PUT", body: { plan }, returnTo: back }), "plan", back, { 404: "missing", 422: "bad_input" });
}

export async function setModule(formData: FormData) {
  const s = slug();
  const id = intId(String(formData.get("id") ?? ""));
  const mod = cleanText(formData.get("module"), 20);
  if (!id || !PILOT_MODULES.some(([k]) => k === mod)) redirect(href(s, "/companies"));
  const back = href(s, `/companies/${id}`);
  const enabled = formData.get("enabled") === "on";
  await run(() => api(`/owner/companies/${id}/modules`, { method: "PUT", body: { module: mod, enabled }, returnTo: back }), "module", back, { 404: "missing", 422: "bad_input" });
}

export async function suspend(formData: FormData) {
  const s = slug();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect(href(s, "/companies"));
  const back = href(s, `/companies/${id}`);
  const reason = cleanText(formData.get("reason"), 200);
  let name = "";
  try {
    name = (await api<Company>(`/owner/companies/${id}`, { returnTo: back })).data.name;
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    redirect(`${back}?notice=missing`);
  }
  if (reason.length < 3) redirect(`${back}?notice=bad_input`);
  if (!confirmMatches(cleanText(formData.get("confirm"), 200), name)) redirect(`${back}?notice=confirm`);
  await run(() => api(`/owner/companies/${id}/suspend`, { method: "POST", body: { reason }, returnTo: back }), "suspended", back, { 422: "bad_input" });
}

export async function resume(formData: FormData) {
  const s = slug();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect(href(s, "/companies"));
  const back = href(s, `/companies/${id}`);
  const reason = cleanText(formData.get("reason"), 200) || "resumed";
  await run(() => api(`/owner/companies/${id}/resume`, { method: "POST", body: { reason }, returnTo: back }), "resumed", back, { 404: "missing", 422: "bad_input" });
}

export async function markHandled(formData: FormData) {
  const s = slug();
  const id = intId(String(formData.get("id") ?? ""));
  const back = href(s, "/enquiries");
  if (!id) redirect(back);
  await run(() => api(`/owner/enquiries/${id}/handled`, { method: "POST", returnTo: back }), "handled", back, { 404: "missing" });
}
