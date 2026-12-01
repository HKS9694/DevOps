"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { agentNotice, toolFromForm } from "@/lib/agents";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeAgents) redirect("/agents");
}

async function run(fn: () => Promise<unknown>, ok: string, anchor = "") {
  let notice = ok;
  try {
    await fn();
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = agentNotice(e.status, e.code);
  }
  redirect(`/agents?notice=${notice}${anchor}`);
}

export type TokenState = { status: "idle" } | { status: "error"; message: string } | { status: "done"; token: string; name: string };

/** The agent token lives only in the returned state: shown once, never stored by the web app. */
export async function createAgent(_prev: TokenState, formData: FormData): Promise<TokenState> {
  const { me } = await getContext();
  if (!uiRights(me).canSeeAgents) return { status: "error", message: "Only company administrators can register agents." };
  const name = String(formData.get("name") ?? "").trim().slice(0, 80);
  const approver = String(formData.get("approver_email") ?? "").trim().slice(0, 320);
  if (!name) return { status: "error", message: "Give the agent a short name." };
  try {
    const { data } = await api<{ token: string }>("/security/agents", { method: "POST", body: { name, approver_email: approver || null }, returnTo: "/agents" });
    return { status: "done", token: data.token, name };
  } catch (e) {
    if (e instanceof ApiError) {
      if (e.status === 409) return { status: "error", message: e.code.includes("already exists") ? "An agent with that name already exists." : "You have reached the limit of agents." };
      if (e.status === 422) return { status: "error", message: "The approver must be a person in your company." };
    }
    return { status: "error", message: "The agent could not be registered. Please try again." };
  }
}

export async function rotateToken(_prev: TokenState, formData: FormData): Promise<TokenState> {
  const { me } = await getContext();
  const id = intId(String(formData.get("id") ?? ""));
  if (!uiRights(me).canSeeAgents || !id) return { status: "error", message: "Not allowed." };
  try {
    const { data } = await api<{ token: string }>(`/security/agents/${id}/token`, { method: "POST", returnTo: "/agents" });
    return { status: "done", token: data.token, name: String(formData.get("name") ?? "") };
  } catch {
    return { status: "error", message: "A new token could not be created. Please try again." };
  }
}

export async function updateAgent(formData: FormData) {
  await guard();
  const id = intId(String(formData.get("id") ?? ""));
  if (!id) redirect("/agents");
  const status = formData.get("status") === "disabled" ? "disabled" : "active";
  const approver = String(formData.get("approver_email") ?? "").trim().slice(0, 320);
  await run(() => api(`/security/agents/${id}`, { method: "PUT", body: { status, approver_email: approver || null }, returnTo: "/agents" }), "agent_saved", `#a-${id}`);
}

export async function saveTool(formData: FormData) {
  await guard();
  const t = toolFromForm(formData);
  if ("error" in t) redirect(`/agents?notice=${t.error}#tools`);
  await run(() => api(`/security/agents/tools/${t.name}`, { method: "PUT", body: t.body, returnTo: "/agents" }), "tool_saved", "#tools");
}

export async function removeTool(formData: FormData) {
  await guard();
  const name = String(formData.get("name") ?? "");
  if (!/^[a-z][a-z0-9_.:-]{0,63}$/.test(name)) redirect("/agents#tools");
  await run(() => api(`/security/agents/tools/${name}`, { method: "DELETE", returnTo: "/agents" }), "tool_removed", "#tools");
}
