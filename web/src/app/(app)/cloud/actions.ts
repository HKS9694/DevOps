"use server";
import { redirect } from "next/navigation";
import { api, ApiError } from "@/lib/backend";
import { intId } from "@/lib/api-path";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { azureBody, type AzureConnection } from "@/lib/azure";
import { scheduleBody, scheduleNotice, type Kind, type ScheduleList } from "@/lib/schedule";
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
  };
  const arn = String(formData.get("role_arn") ?? "").trim().slice(0, 600);
  if (arn) body.role_arn = arn;                         // normally left empty: the role ARN is worked out from the account id
  if (regions.length > 0) body.regions = regions;
  await run(() => api("/security/aws", { method: "PUT", body, returnTo: "/cloud" }), "saved", { 422: "bad_input" });
}

export async function verifyRole() {
  await guard();
  await run(() => api("/security/aws/verify", { method: "POST", returnTo: "/cloud" }), "verified", { 429: "wait", 404: "failed", 502: "failed" });
}

/** Used by the page while it waits for the customer to create the role: no redirect, just the outcome. */
export async function pollRole(): Promise<"connected" | "rejected" | "waiting" | "wait" | "failed"> {
  await guard();
  try {
    const r = (await api<{ status: string; ok: boolean }>("/security/aws/verify", { method: "POST", returnTo: "/cloud" })).data;
    return r.status === "connected" ? "connected" : r.status === "rejected" ? "rejected" : "waiting";
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    return e.status === 429 ? "wait" : "failed";
  }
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

// ---- scan schedules (when our read-only scan runs; the backend checks every rule again)
const KINDS: Kind[] = ["security", "cost"];
const kindOf = (formData: FormData): Kind | null => {
  const k = String(formData.get("kind") ?? "");
  return KINDS.find((x) => x === k) ?? null;
};

async function runSchedule(fn: () => Promise<unknown>, ok: string) {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = scheduleNotice(e.status);
  }
  redirect(`/cloud?notice=${notice}#schedule`);
}

export async function saveSchedule(formData: FormData) {
  await guard();
  const kind = kindOf(formData);
  if (!kind) redirect("/cloud#schedule");
  const { data } = await api<ScheduleList>("/security/cloud/schedules", { returnTo: "/cloud" });
  const parsed = scheduleBody(formData, data.min_gap_hours);
  if ("error" in parsed) redirect(`/cloud?notice=${parsed.error}#schedule`);
  await runSchedule(() => api(`/security/cloud/schedules/${kind}`, { method: "PUT", body: parsed.body, returnTo: "/cloud" }), "schedule_saved");
}

export async function pauseSchedule(formData: FormData) {
  await guard();
  const kind = kindOf(formData);
  if (!kind) redirect("/cloud#schedule");
  await runSchedule(() => api(`/security/cloud/schedules/${kind}/pause`, { method: "POST", returnTo: "/cloud" }), "schedule_paused");
}

export async function resumeSchedule(formData: FormData) {
  await guard();
  const kind = kindOf(formData);
  if (!kind) redirect("/cloud#schedule");
  await runSchedule(() => api(`/security/cloud/schedules/${kind}/resume`, { method: "POST", returnTo: "/cloud" }), "schedule_resumed");
}

export async function saveTimezone(formData: FormData) {
  await guard();
  const timezone = String(formData.get("timezone") ?? "").slice(0, 64);
  await runSchedule(() => api("/security/cloud/timezone", { method: "PUT", body: { timezone }, returnTo: "/cloud" }), "timezone_saved");
}

// ---- Azure connection (a customer's own app registration with read-only roles). The client secret goes to the backend and
// nowhere else: never into a redirect URL, a log line or a page.
async function runAzure(fn: () => Promise<unknown>, ok: string) {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 422 ? "az_bad_input" : e.status === 429 ? "wait" : e.status === 403 || e.status === 404 ? "forbidden" : "failed";
  }
  redirect(`/cloud?cloud=azure&notice=${notice}`);
}

export async function saveAzure(formData: FormData) {
  await guard();
  const current = (await api<AzureConnection>("/security/cloud/azure", { returnTo: "/cloud" })).data;
  const parsed = azureBody(formData, current.status !== undefined);
  if ("error" in parsed) redirect(`/cloud?cloud=azure&notice=${parsed.error}`);
  await runAzure(() => api("/security/cloud/azure", { method: "PUT", body: parsed.body, returnTo: "/cloud" }), "az_saved");
}

export async function verifyAzure() {
  await guard();
  await runAzure(() => api("/security/cloud/azure/verify", { method: "POST", returnTo: "/cloud" }), "az_verified");
}

export async function disconnectAzure() {
  await guard();
  await runAzure(() => api("/security/cloud/azure", { method: "DELETE", returnTo: "/cloud" }), "az_disconnected");
}
