"use server";
import { redirect } from "next/navigation";
import { getMe, rememberTenant } from "@/lib/me";
import { intId } from "@/lib/api-path";
import { safeReturnTo } from "@/lib/safe-redirect";

/** Staff switch tenant. Only a tenant that /me lists for this person is accepted. */
export async function selectTenant(formData: FormData) {
  const me = await getMe();
  const id = intId(String(formData.get("tenant") ?? ""));
  if (me.kind === "staff" && id && me.tenants.some((t) => t.id === id)) await rememberTenant(id);
  const back = safeReturnTo(String(formData.get("returnTo") ?? ""), "/overview");
  redirect(back === "/" ? "/overview" : back);               // "/" is the public website now, not the dashboard
}
