"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { backupNotice, parseHours } from "@/lib/backups";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeBackups) redirect("/backups");
}

async function run(fn: () => Promise<unknown>, ok: string, anchor = "") {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = backupNotice(e.status);
  }
  redirect(`/backups?notice=${notice}${anchor}`);
}

/** Read-only check of the customer's backups. Changes nothing in their account. */
export async function checkNow() {
  await guard();
  await run(() => api("/security/backups/sync", { method: "POST", returnTo: "/backups" }), "checked");
}

export async function saveSettings(formData: FormData) {
  await guard();
  const hours = parseHours(formData.get("freshness_hours"));
  if (hours === null) redirect("/backups?notice=invalid");
  await run(() => api("/security/backups/settings", { method: "PUT", body: { freshness_hours: hours }, returnTo: "/backups" }), "saved");
}

export async function setCritical(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/backups");
  const v = String(formData.get("critical") ?? "");
  const critical = v === "yes" ? true : v === "no" ? false : null;
  await run(() => api(`/security/backups/${id}/critical`, { method: "PUT", body: { critical }, returnTo: "/backups" }), "marked", `#r-${id}`);
}
