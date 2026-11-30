"use server";
import { redirect } from "next/navigation";
import { intId } from "@/lib/api-path";
import { api, ApiError } from "@/lib/backend";
import { pickFrameworks, type Pack } from "@/lib/compliance";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

async function guard() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCompliance) redirect("/compliance");
}

export async function saveProfile(formData: FormData) {
  await guard();
  const pack = (await api<Pack>("/compliance/pack", { returnTo: "/compliance" })).data;
  const frameworks = pickFrameworks(formData.getAll("frameworks"), pack.frameworks.map((f) => f.id));
  if (frameworks.length === 0) redirect("/compliance?notice=pick_one");
  const home_region = String(formData.get("home_region") ?? "").trim().slice(0, 8);
  let notice = "profile_saved";
  try {
    await api("/compliance/profile", { method: "PUT", body: { frameworks, home_region }, returnTo: "/compliance" });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 422 ? "bad_region" : "failed";
  }
  redirect(`/compliance?notice=${notice}`);
}

export async function createAssessment(formData: FormData) {
  await guard();
  const copy = intId(String(formData.get("copy_from") ?? ""));
  let id: number | null = null;
  let notice = "failed";
  try {
    const body: Record<string, unknown> = copy ? { copy_from: copy } : {};
    id = (await api<{ id: number }>("/compliance/assessments", { method: "POST", body, returnTo: "/compliance" })).data.id;
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    notice = e.status === 422 ? "pick_one" : "failed";
  }
  redirect(id ? `/compliance/${id}` : `/compliance?notice=${notice}`);
}
