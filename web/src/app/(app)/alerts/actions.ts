"use server";
import { redirect } from "next/navigation";
import { api, ApiError } from "@/lib/backend";
import { intId } from "@/lib/api-path";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { destinationBody, type DestinationList } from "@/lib/alerts";

/** Re-check the role, call the backend (the authority), and come back with a short notice code. Secrets only travel
 *  from the form to the backend; they are never put in an address, a notice or a log line. */
async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeAlerts) redirect("/alerts");
}

function back(notice: string, extra: Record<string, string> = {}): never {
  const p = new URLSearchParams({ notice, ...extra });
  redirect(`/alerts?${p.toString()}`);
}

async function run(fn: () => Promise<void>, ok: string, errors: Record<number, string> = {}) {
  let notice = ok, extra: Record<string, string> = {};
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = errors[e.status] ?? (e.status === 403 ? "forbidden" : "failed");
    if (e.status === 422 && e.detail) extra = { msg: Object.values(e.detail)[0] ?? "" };
  }
  back(notice, extra);
}

export async function saveDestination(formData: FormData) {
  await guard();
  const kinds = (await api<DestinationList>("/security/alerts/destinations", { returnTo: "/alerts" })).data.kinds;
  const body = destinationBody(formData, kinds);
  const id = intId(String(formData.get("id") ?? ""));
  await run(async () => {
    await api(id ? `/security/alerts/destinations/${id}` : "/security/alerts/destinations", { method: id ? "PUT" : "POST", body, returnTo: "/alerts" });
  }, id ? "changed" : "added", { 422: "invalid", 409: "limit" });
}

export async function setEnabled(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) back("failed");
  await run(async () => { await api(`/security/alerts/destinations/${id}/enabled`, { method: "PUT", body: { enabled: formData.get("enabled") === "1" }, returnTo: "/alerts" }); },
    formData.get("enabled") === "1" ? "resumed" : "paused", { 404: "failed" });
}

export async function removeDestination(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) back("failed");
  await run(async () => { await api(`/security/alerts/destinations/${id}`, { method: "DELETE", returnTo: "/alerts" }); }, "removed", { 404: "failed" });
}

export async function testDestination(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) back("failed");
  let notice = "test_ok", extra: Record<string, string> = {};
  try {
    const r = (await api<{ ok: boolean; reason: string | null; external_ref: string | null }>(`/security/alerts/destinations/${id}/test`, { method: "POST", returnTo: "/alerts" })).data;
    if (!r.ok) { notice = "test_failed"; extra = { reason: r.reason ?? "" }; }
    else if (r.external_ref) extra = { ref: r.external_ref };
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 429 ? "wait" : e.status === 403 ? "forbidden" : "failed";
  }
  back(notice, { ...extra, d: String(id) });
}
