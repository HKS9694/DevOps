import { intId } from "@/lib/api-path";
import { apiRaw, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { me } = await getContext();
  const id = intId((await params).id);
  if (!uiRights(me).canSeeCompliance || !id) return new Response("Not available", { status: 403 });
  try {
    const res = await apiRaw(`/compliance/assessments/${id}/report`, { returnTo: `/compliance/${id}` });
    return new Response(await res.arrayBuffer(), {
      headers: { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="readiness-report-${id}.pdf"`, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
    });
  } catch (e) {
    if (e instanceof ApiError) return new Response("Not available", { status: e.status === 404 ? 404 : 502 });
    throw e;
  }
}
