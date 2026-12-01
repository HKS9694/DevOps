import { AWS_TEMPLATE } from "@/lib/aws-template";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

/** The role template, for signed-in company admins only (the proxy already requires a session). */
export async function GET() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCloud) return new Response("Not available", { status: 403 });
  return new Response(AWS_TEMPLATE, {
    headers: { "Content-Type": "text/yaml; charset=utf-8", "Content-Disposition": 'attachment; filename="esysecure-watch-readonly-role.yaml"', "Cache-Control": "no-store" },
  });
}
