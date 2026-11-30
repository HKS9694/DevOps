"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { needsConfirmation, type Pending } from "@/lib/approvals";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

/** Approve or reject a request that names me as the approver. The backend is the authority:
 *  it only accepts the named approver, never the requester, and never an expired request. */
export async function decide(formData: FormData) {
  const id = intId(String(formData.get("id") ?? ""));
  const decision = String(formData.get("decision") ?? "");
  const { me } = await getContext();
  if (!id || !["approve", "reject"].includes(decision) || !uiRights(me).canApprove) redirect("/approvals");

  if (decision === "approve") {
    // Re-read my pending list rather than trusting the form about what kind of request this is.
    const mine = (await api<Pending[]>("/actions/pending", { returnTo: "/approvals" })).data;
    const req = mine.find((p) => p.id === id);
    if (req && needsConfirmation(req.action_type) && formData.get("confirm") !== "yes") redirect("/approvals?notice=confirm");
  }
  let notice = decision === "approve" ? "approved" : "rejected";
  try {
    await api(`/actions/${id}/decision`, { method: "POST", body: { approve: decision === "approve" }, returnTo: "/approvals" });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 409 || e.status === 410 ? "stale" : e.status === 403 || e.status === 404 ? "forbidden" : "failed";
  }
  redirect(`/approvals?notice=${notice}`);
}
