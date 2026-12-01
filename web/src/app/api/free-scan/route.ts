import { NextResponse } from "next/server";
import { clientIp, publicCall } from "@/lib/public-api";
import { isJsonContentType } from "@/lib/json-request";

export async function POST(req: Request) {
  if (!isJsonContentType(req.headers.get("content-type"))) return NextResponse.json({ message: "Unsupported request." }, { status: 415 });
  let body: { email?: unknown; consent?: unknown };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ message: "Bad request." }, { status: 400 });
  }
  if (typeof body.email !== "string" || body.email.length > 254 || body.consent !== true) {
    return NextResponse.json({ message: "Please check the address and tick the consent box." }, { status: 422 });
  }
  const r = await publicCall("/public/free-scan", { email: body.email, consent: true }, clientIp(req.headers.get("x-forwarded-for")));
  if ("data" in r) return NextResponse.json({ status: "check_your_email" }, { status: 202 });
  return NextResponse.json({ message: r.message }, { status: r.status === 422 || r.status === 429 ? r.status : 503 });
}
