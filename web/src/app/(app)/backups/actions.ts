"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { backupNotice, parseHours, sandboxNotice } from "@/lib/backups";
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

async function runSandbox(fn: () => Promise<unknown>, ok: string, anchor = "#sandbox") {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = sandboxNotice(e.status, e.code);
  }
  redirect(`/backups?notice=${notice}${anchor}`);
}

export async function connectSandbox(formData: FormData) {
  await guard();
  const body = {
    account_id: String(formData.get("account_id") ?? "").trim().slice(0, 12),
    role_arn: String(formData.get("role_arn") ?? "").trim().slice(0, 600),
    region: String(formData.get("region") ?? "").trim().slice(0, 20),
  };
  await runSandbox(() => api("/security/backups/sandbox", { method: "PUT", body, returnTo: "/backups" }), "sandbox_saved");
}

export async function verifySandbox() {
  await guard();
  await runSandbox(() => api("/security/backups/sandbox/verify", { method: "POST", returnTo: "/backups" }), "sandbox_checked");
}

export async function removeSandbox() {
  await guard();
  await runSandbox(() => api("/security/backups/sandbox", { method: "DELETE", returnTo: "/backups" }), "sandbox_removed");
}

/** Only asks another administrator to approve. Nothing is created anywhere until they do. */
export async function requestRestore(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/backups");
  await runSandbox(() => api(`/security/backups/${id}/restore-test`, { method: "POST", returnTo: "/backups" }), "restore_requested", `#r-${id}`);
}
