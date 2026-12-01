import { NextResponse, type NextRequest } from "next/server";
import { buildCsp, securityHeaders } from "@/lib/csp";
import { unseal } from "@/lib/seal";

/**
 * Runs before every page request: sets a per-request CSP nonce and security headers, and does an
 * optimistic sign-in check (cookie present, decryptable, not expired) so anonymous visitors are
 * sent to /login. This is only a convenience: the backend verifies the token on every API call.
 */
const PUBLIC = [
  /^\/login(\/[a-z-]+)?$/, /^\/auth\//, /^\/free-scan(\/verify)?$/, /^\/api\/free-scan(\/verify)?$/,
  // the company website
  /^\/$/, /^\/products(\/[a-z-]+){1,2}$/, /^\/services$/, /^\/contact$/, /^\/privacy$/, /^\/terms$/, /^\/api\/enquiry$/, /^\/robots\.txt$/, /^\/sitemap\.xml$/,
];

export async function proxy(req: NextRequest) {
  const appUrl = (process.env.APP_URL ?? req.nextUrl.origin).replace(/\/$/, "");
  const https = appUrl.startsWith("https://");
  const dev = process.env.NODE_ENV === "development";
  let issuerOrigin: string[] = [];
  try {
    issuerOrigin = process.env.OIDC_ISSUER ? [new URL(process.env.OIDC_ISSUER).origin] : [];
  } catch {
    /* misconfigured issuer is reported by the login route */
  }
  const nonce = btoa(crypto.randomUUID());
  const csp = buildCsp(nonce, { dev, https, formActionExtra: issuerOrigin });
  const { pathname, search } = req.nextUrl;

  let response: NextResponse;
  const isPublic = PUBLIC.some((r) => r.test(pathname));
  const secret = process.env.AUTH_SECRET ?? "";
  const cookieName = https ? "__Host-it_session" : "it_session";
  const signedIn = secret.length >= 32 && (await unseal(req.cookies.get(cookieName)?.value, secret, "session")) !== null;

  if (!isPublic && !signedIn) {
    const to = new URL(`/login?returnTo=${encodeURIComponent(pathname + search)}`, appUrl);
    response = NextResponse.redirect(to, 303);
    response.cookies.set(cookieName, "", { path: "/", maxAge: 0 });
  } else {
    const requestHeaders = new Headers(req.headers);
    requestHeaders.set("x-nonce", nonce);
    requestHeaders.set("x-pathname", pathname);                 // lets the dashboard layout show one product's menu
    requestHeaders.set("Content-Security-Policy", csp);
    response = NextResponse.next({ request: { headers: requestHeaders } });
  }
  response.headers.set("Content-Security-Policy", csp);
  for (const [k, v] of Object.entries(securityHeaders(https))) response.headers.set(k, v);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
