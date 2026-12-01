"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { keyNotice, parseDays } from "@/lib/keys";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeKeys) redirect("/keys");
}

async function run(fn: () => Promise<unknown>, ok: string, anchor = "") {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 409 ? (e.code.includes("human") ? "no_approver" : e.code.includes("owner") ? "no_owner" : e.code.includes("waiting") ? "pending" : "conflict") : keyNotice(e.status);
  }
  redirect(`/keys?notice=${notice}${anchor}`);
}

export async function syncNow() {
  await guard();
  await run(() => api("/security/keys/sync", { method: "POST", returnTo: "/keys" }), "synced");
}

export async function saveSettings(formData: FormData) {
  await guard();
  const unused = parseDays(formData.get("unused_days")), rotate = parseDays(formData.get("rotate_days"));
  if (unused === null || rotate === null) redirect("/keys?notice=invalid");
  await run(() => api("/security/keys/settings", { method: "PUT", body: { unused_days: unused, rotate_days: rotate }, returnTo: "/keys" }), "settings_saved");
}

export async function assignOwner(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/keys");
  const email = String(formData.get("owner_email") ?? "").trim().slice(0, 320);
  await run(() => api(`/security/keys/${id}/owner`, { method: "PUT", body: { owner_email: email || null }, returnTo: "/keys" }), "owner_saved", `#k-${id}`);
}

/** Only asks the owner's manager to approve. Nothing is changed in any cloud or directory. */
export async function requestDisable(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/keys");
  await run(() => api(`/security/keys/${id}/disable-request`, { method: "POST", returnTo: "/keys" }), "disable_requested", `#k-${id}`);
}
