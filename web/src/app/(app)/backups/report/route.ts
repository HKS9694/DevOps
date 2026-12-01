import { apiRaw, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

export async function GET() {
  const { me } = await getContext();
  if (!uiRights(me).canSeeBackups) return new Response("Not available", { status: 403 });
  try {
    const res = await apiRaw("/security/backups/report", { returnTo: "/backups" });
    return new Response(await res.arrayBuffer(), {
      headers: { "Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="ransomware-readiness-report.pdf"', "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
    });
  } catch (e) {
    if (e instanceof ApiError) return new Response("Not available", { status: e.status === 404 ? 404 : 502 });
    throw e;
  }
}
