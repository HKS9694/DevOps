import { intId } from "@/lib/api-path";
import { apiRaw, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

/** Evidence download, always as an attachment. The backend checks the file belongs to the caller's company. */
export async function GET(_req: Request, { params }: { params: Promise<{ fileId: string }> }) {
  const { me } = await getContext();
  const id = intId((await params).fileId);
  if (!uiRights(me).canSeeCompliance || !id) return new Response("Not available", { status: 403 });
  try {
    const res = await apiRaw(`/compliance/evidence/${id}`, { returnTo: "/compliance" });
    const headers = new Headers({ "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; sandbox" });
    for (const h of ["content-type", "content-disposition"]) {
      const v = res.headers.get(h);
      if (v) headers.set(h, v);
    }
    return new Response(await res.arrayBuffer(), { headers });
  } catch (e) {
    if (e instanceof ApiError) return new Response("Not found", { status: e.status === 404 ? 404 : 502 });
    throw e;
  }
}
