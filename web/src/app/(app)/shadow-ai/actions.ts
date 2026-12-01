"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { policyFromForm, type ShadowPolicy } from "@/lib/shadow";

async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeShadowAi) redirect("/shadow-ai");
}

/** Saves the policy. The backend refuses to switch the guard on until the employee notice is confirmed. */
export async function savePolicy(formData: FormData) {
  await guard();
  const current = (await api<ShadowPolicy>("/security/shadow-ai/policy", { returnTo: "/shadow-ai" })).data;
  const r = policyFromForm(formData, current.sites.map((s) => s.id), current.rules.map((x) => x.id));
  if ("error" in r) redirect(`/shadow-ai?notice=${r.error}`);
  let notice = "saved";
  try {
    await api("/security/shadow-ai/policy", { method: "PUT", body: r.body, returnTo: "/shadow-ai" });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 403 ? "forbidden" : e.status === 422 ? "notice_required" : "failed";
  }
  redirect(`/shadow-ai?notice=${notice}`);
}

export type TokenState = { status: "idle" } | { status: "error"; message: string } | { status: "done"; token: string };

/** The token lives only in the returned state: shown once, never stored by the web app. */
export async function createToken(_prev: TokenState, formData: FormData): Promise<TokenState> {
  const { me } = await getContext();
  if (!uiRights(me).canSeeShadowAi) return { status: "error", message: "Only company administrators can create enrolment tokens." };
  const label = String(formData.get("label") ?? "").trim().slice(0, 80);
  if (!label) return { status: "error", message: "Give the token a short name, for example “All laptops”." };
  try {
    const { data } = await api<{ token: string }>("/security/shadow-ai/tokens", { method: "POST", body: { label }, returnTo: "/shadow-ai" });
    return { status: "done", token: data.token };
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) return { status: "error", message: "You already have 20 active tokens. Revoke one you no longer use." };
    return { status: "error", message: "The token could not be created. Please try again." };
  }
}

export async function revokeToken(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/shadow-ai");
  let notice = "revoked";
  try {
    await api(`/security/shadow-ai/tokens/${id}`, { method: "DELETE", returnTo: "/shadow-ai" });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 403 || e.status === 404 ? "forbidden" : "failed";
  }
  redirect(`/shadow-ai?notice=${notice}`);
}
