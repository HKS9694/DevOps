import { NextResponse } from "next/server";
import { intId } from "@/lib/api-path";
import { apiRaw, ApiError } from "@/lib/backend";
import { CONTROL_ID, MAX_UPLOAD_BYTES } from "@/lib/compliance";
import { config } from "@/lib/config";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { sameOrigin } from "@/lib/same-origin";

/** Evidence upload from a plain HTML form (no script needed). Same-origin POSTs only; the file is
 *  size-checked here, then the backend decides on type, virus scan and storage. */
export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const base = new URL(config().appUrl);
  const back = (id: number | string, notice: string, c = "") => NextResponse.redirect(new URL(`/compliance/${id}?notice=${notice}${c}`, base), 303);
  if (!sameOrigin(req.headers.get("origin"), config().appUrl)) return new NextResponse("Forbidden", { status: 403 });
  const { me } = await getContext();
  const { id: rawId } = await params;
  const id = intId(rawId);
  if (!uiRights(me).canSeeCompliance || !id) return NextResponse.redirect(new URL("/compliance", base), 303);
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (declared > MAX_UPLOAD_BYTES + 64 * 1024) return back(id, "upload_too_large");
  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    return back(id, "upload_failed");
  }
  const control = String(form.get("control") ?? "");
  const file = form.get("file");
  if (!CONTROL_ID.test(control)) return back(id, "upload_failed");
  const anchor = `#c-${control}`;
  if (!(file instanceof File) || file.size === 0) return back(id, "upload_empty", anchor);
  if (file.size > MAX_UPLOAD_BYTES) return back(id, "upload_too_large", anchor);
  try {
    await apiRaw(`/compliance/assessments/${id}/evidence/${control}`, {
      method: "POST", query: { filename: file.name.slice(0, 200) }, bytes: new Uint8Array(await file.arrayBuffer()), returnTo: `/compliance/${id}`,
    });
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    const notice = e.status === 413 ? "upload_too_large" : e.status === 415 ? "upload_type" : e.status === 422 && e.code.includes("virus") ? "upload_virus"
      : e.status === 422 ? "upload_empty" : e.status === 409 ? (e.code.includes("archived") ? "archived" : "upload_limit") : "upload_unavailable";
    return back(id, notice, anchor);
  }
  return back(id, "uploaded", anchor);
}
