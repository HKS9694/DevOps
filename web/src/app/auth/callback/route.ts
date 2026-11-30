import { NextResponse, type NextRequest } from "next/server";
import { config } from "@/lib/config";
import { finishLogin, TX_COOKIE } from "@/lib/oidc";
import { writeSession } from "@/lib/session";

export const dynamic = "force-dynamic";

/** The IdP sends the browser back here with a code; exchange it and start the session. */
export async function GET(req: NextRequest) {
  const c = config();
  try {
    const r = await finishLogin(req.nextUrl.search, req.cookies.get(TX_COOKIE)?.value);
    await writeSession(r.accessToken, r.expiresIn);
    const res = NextResponse.redirect(new URL(r.returnTo, c.appUrl), 303);
    res.cookies.set(TX_COOKIE, "", { path: "/auth", maxAge: 0 });
    return res;
  } catch (e) {
    // Never show protocol details to the user; log the class of failure only (no tokens, no codes).
    console.error("login failed:", e instanceof Error ? e.name : "unknown error");
    const res = NextResponse.redirect(new URL("/login?error=failed", c.appUrl), 303);
    res.cookies.set(TX_COOKIE, "", { path: "/auth", maxAge: 0 });
    return res;
  }
}
