import { NextResponse } from "next/server";
import { publicCall } from "@/lib/public-api";
import { isJsonContentType } from "@/lib/json-request";

export async function POST(req: Request) {
  if (!isJsonContentType(req.headers.get("content-type"))) return NextResponse.json({ message: "Unsupported request." }, { status: 415 });
  let body: { token?: unknown };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ message: "Bad request." }, { status: 400 });
  }
  if (typeof body.token !== "string" || body.token.length < 20 || body.token.length > 200) {
    return NextResponse.json({ message: "This link is invalid or has expired. Start again to get a new one." }, { status: 404 });
  }
  const r = await publicCall("/public/free-scan/verify", { token: body.token });
  if ("data" in r) return NextResponse.json(r.data);
  return NextResponse.json({ message: r.message }, { status: r.status === 404 ? 404 : 503 });
}
