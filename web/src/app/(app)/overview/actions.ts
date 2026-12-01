"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { fixNotice, STATUS_CHOICES } from "@/lib/overview";
import { uiRights } from "@/lib/roles";

async function guard(formData: FormData) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeOverview) redirect("/overview");
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/overview");
  return id;
}

/** Marks a finding acknowledged, fixed, ignored or open again. The backend audits every change. */
export async function changeStatus(formData: FormData) {
  const id = await guard(formData);
  const status = String(formData.get("status") ?? "");
  if (!(STATUS_CHOICES as readonly string[]).includes(status)) redirect("/overview?notice=pick_status");
  let notice = "status_saved";
  try {
    await api(`/security/findings/${id}/status`, { method: "POST", body: { status }, returnTo: "/overview" });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 403 || e.status === 404 ? "forbidden" : "failed";
  }
  redirect(`/overview?notice=${notice}#f-${id}`);
}

/** Asks the person's manager to approve the fix. Nothing is changed until they approve. */
export async function requestFix(formData: FormData) {
  const id = await guard(formData);
  let notice = "fix_requested";
  try {
    await api(`/security/findings/${id}/fix`, { method: "POST", returnTo: "/overview" });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = fixNotice(e.status, e.code);
  }
  redirect(`/overview?notice=${notice}#f-${id}`);
}
