"use server";
import { redirect } from "next/navigation";
import { api, ApiError } from "@/lib/backend";
import { intId } from "@/lib/api-path";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { parseRegions } from "@/lib/watchdog";

/** Same pattern as the Security page: re-check the role, call the backend (the authority), and go
 *  back with a short notice code. Nothing here changes anything in the customer's AWS account. */
async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCloud) redirect("/cloud");
}

async function run(fn: () => Promise<unknown>, ok: string, errors: Record<number, string> = {}) {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = errors[e.status] ?? (e.status === 403 ? "forbidden" : "failed");
  }
  redirect(`/cloud?notice=${notice}`);
}

export async function saveConnection(formData: FormData) {
  await guard();
  const regions = parseRegions(String(formData.get("regions") ?? ""));
  if (regions === null) redirect("/cloud?notice=bad_regions");
  const body: Record<string, unknown> = {
    account_id: String(formData.get("account_id") ?? "").trim().slice(0, 12),
    role_arn: String(formData.get("role_arn") ?? "").trim().slice(0, 600),
  };
  if (regions.length > 0) body.regions = regions;
  await run(() => api("/security/aws", { method: "PUT", body, returnTo: "/cloud" }), "saved", { 422: "bad_input" });
}

export async function verifyRole() {
  await guard();
  await run(() => api("/security/aws/verify", { method: "POST", returnTo: "/cloud" }), "verified", { 429: "wait", 404: "failed", 502: "failed" });
}

export async function scanNow() {
  await guard();
  await run(() => api("/security/aws/scan", { method: "POST", returnTo: "/cloud" }), "scan_queued", { 429: "too_soon", 409: "busy", 502: "unavailable" });
}

export async function disconnect() {
  await guard();
  await run(() => api("/security/aws", { method: "DELETE", returnTo: "/cloud" }), "disconnected");
}

export async function acknowledgeFinding(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/cloud");
  await run(() => api(`/security/aws/findings/${id}/acknowledge`, { method: "POST", returnTo: "/cloud" }), "acknowledged");
}
