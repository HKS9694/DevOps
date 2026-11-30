import { NextResponse, type NextRequest } from "next/server";
import { config } from "@/lib/config";
import { endSessionUrl } from "@/lib/oidc";
import { clearSession } from "@/lib/session";

export const dynamic = "force-dynamic";

/** POST only, and only from our own pages (Origin check), so other sites cannot sign users out. */
export async function POST(req: NextRequest) {
  const c = config();
  if (req.headers.get("origin") !== new URL(c.appUrl).origin) {
    return new NextResponse("Forbidden", { status: 403 });
  }
  await clearSession();
  const idp = await endSessionUrl();
  return NextResponse.redirect(idp ?? new URL("/login?signedout=1", c.appUrl), 303);
}
