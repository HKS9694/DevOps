"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { settingsFromForm } from "@/lib/security";

/** Every action re-checks the role and sends the user back with a short notice code. The backend
 *  is the authority (tenant admin + module switched on); nothing here trusts the form for rights. */
async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeSecurity) redirect("/security");
}

async function run(fn: () => Promise<unknown>, ok: string, errors: Record<number, string> = {}) {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = errors[e.status] ?? (e.status === 403 || e.status === 404 ? "forbidden" : "failed");
  }
  redirect(`/security?notice=${notice}`);
}

export async function addDomain(formData: FormData) {
  await guard();
  const domain = String(formData.get("domain") ?? "").trim().slice(0, 253);
  await run(() => api("/security/domains", { method: "POST", body: { domain }, returnTo: "/security" }), "added", { 409: "duplicate", 422: "bad_domain" });
}

export async function verifyDomain(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/security");
  await run(() => api(`/security/domains/${id}/verify`, { method: "POST", returnTo: "/security" }), "verified", { 422: "no_record", 429: "wait", 502: "dns_down", 409: "taken", 410: "token_expired" });
}

export async function renewDomain(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/security");
  await run(() => api(`/security/domains/${id}/renew`, { method: "POST", returnTo: "/security" }), "renewed", { 409: "taken" });
}

export async function removeDomain(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/security");
  await run(() => api(`/security/domains/${id}`, { method: "DELETE", returnTo: "/security" }), "removed");
}

export async function acknowledge(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/security");
  await run(() => api(`/security/exposures/${id}/acknowledge`, { method: "POST", returnTo: "/security" }), "acknowledged");
}

export async function saveSettings(formData: FormData) {
  await guard();
  await run(() => api("/security/settings", { method: "PUT", body: settingsFromForm(formData), returnTo: "/security" }), "saved", { 422: "bad_settings" });
}
