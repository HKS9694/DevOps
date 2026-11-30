"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

/** Marks a ticket resolved. The backend re-checks everything; the UI check only avoids a round trip. */
export async function resolveTicket(formData: FormData) {
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/tickets");
  const note = String(formData.get("note") ?? "").slice(0, 2000);
  const { me, tenantId } = await getContext();
  if (!uiRights(me).canResolve) redirect(`/tickets/${id}`);
  let notice = "resolved";
  try {
    await api(`/tickets/${id}/resolve`, { method: "POST", body: { resolution_note: note || null }, tenantId, returnTo: `/tickets/${id}` });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 409 ? "conflict" : "failed";
  }
  redirect(`/tickets/${id}?notice=${notice}`);
}
