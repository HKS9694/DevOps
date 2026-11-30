import { NextResponse, type NextRequest } from "next/server";
import { config } from "@/lib/config";
import { startLogin, TX_COOKIE } from "@/lib/oidc";

export const dynamic = "force-dynamic";

/** Starts the sign-in: redirects to the IdP. `reauth=1` forces a fresh password prompt. */
export async function GET(req: NextRequest) {
  const c = config();
  try {
    const { url, txCookie, txMaxAge } = await startLogin(req.nextUrl.searchParams.get("returnTo"), {
      fresh: req.nextUrl.searchParams.get("reauth") === "1",
    });
    const res = NextResponse.redirect(url, 302);
    res.cookies.set(TX_COOKIE, txCookie, { httpOnly: true, secure: c.https, sameSite: "lax", path: "/auth", maxAge: txMaxAge });
    return res;
  } catch (e) {
    console.error("login start failed:", e instanceof Error ? e.message : "unknown error");
    return NextResponse.redirect(new URL("/login?error=idp", c.appUrl), 303);
  }
}
