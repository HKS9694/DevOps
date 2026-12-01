import { NextResponse } from "next/server";
import { isJsonContentType } from "@/lib/json-request";
import { clientIp, publicCall } from "@/lib/public-api";

const KINDS = ["support", "project", "demo", "general"];
const PRODUCTS = ["", "esyit_manage", "esysecure_watch"];
const str = (v: unknown, max: number) => (typeof v === "string" && v.length <= max ? v : null);

/** The website's contact form. Same-origin only, JSON only, fields checked here and again by the backend. */
export async function POST(req: Request) {
  if (!isJsonContentType(req.headers.get("content-type"))) return NextResponse.json({ message: "Unsupported request." }, { status: 415 });
  let b: Record<string, unknown>;
  try {
    b = (await req.json()) as Record<string, unknown>;
  } catch {
    return NextResponse.json({ message: "Bad request." }, { status: 400 });
  }
  const kind = str(b.kind, 10), product = str(b.product ?? "", 20), name = str(b.name, 200), email = str(b.email, 254), company = str(b.company ?? "", 240),
    message = str(b.message, 4000), website = str(b.website ?? "", 200);
  if (!kind || !KINDS.includes(kind) || product === null || !PRODUCTS.includes(product) || !name || !email || company === null || !message || website === null || b.consent !== true) {
    return NextResponse.json({ message: "Please check the form and tick the consent box." }, { status: 422 });
  }
  const r = await publicCall("/public/enquiry", { kind, product, name, email, company, message, consent: true, website }, clientIp(req.headers.get("x-forwarded-for")));
  if ("data" in r) return NextResponse.json({ status: "received" }, { status: 202 });
  return NextResponse.json({ message: r.message }, { status: r.status === 422 || r.status === 429 ? r.status : 503 });
}
