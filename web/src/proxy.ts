import { NextResponse, type NextRequest } from "next/server";
import { buildCsp, securityHeaders } from "@/lib/csp";
import { unseal } from "@/lib/seal";
import { consoleSlug, routeFor } from "@/lib/owner";
import { ESYIT_ONLY_PATH, esyitEnabled } from "@/lib/features";

/**
 * Runs before every page request: sets a per-request CSP nonce and security headers, and does an
 * optimistic sign-in check (cookie present, decryptable, not expired) so anonymous visitors are
 * sent to /login. This is only a convenience: the backend verifies the token on every API call.
 */
const PUBLIC = [
  /^\/login(\/[a-z-]+)?$/, /^\/auth\//, /^\/free-scan(\/verify)?$/, /^\/api\/free-scan(\/verify)?$/,
  // the company website
  /^\/$/, /^\/products(\/[a-z-]+){1,2}$/, /^\/services$/, /^\/contact$/, /^\/privacy$/, /^\/terms$/, /^\/api\/enquiry$/, /^\/robots\.txt$/, /^\/sitemap\.xml$/, /^\/(icon|apple-icon)\.png$/,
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

  const route = routeFor(pathname, consoleSlug(process.env.OWNER_CONSOLE_PATH));
  const withNonce = () => {
    const h = new Headers(req.headers);
    h.set("x-nonce", nonce);
    h.set("Content-Security-Policy", csp);
    return h;
  };

  if (route.kind === "hidden" && signedIn) {
    // The internal path is never reachable directly: answer like any page that does not exist (anonymous visitors get the usual sign-in redirect every unknown path gets).
    response = NextResponse.rewrite(new URL("/page-that-does-not-exist", req.url), { request: { headers: withNonce() } });
  } else if (route.kind === "console") {
    if (!signedIn) {
      response = NextResponse.redirect(new URL(`/auth/login?returnTo=${encodeURIComponent(pathname + search)}`, appUrl), 303);
    } else {
      response = NextResponse.rewrite(new URL(route.rewriteTo + search, req.url), { request: { headers: withNonce() } });
    }
    response.headers.set("X-Robots-Tag", "noindex, nofollow");
    response.headers.set("Cache-Control", "no-store");
  } else if (signedIn && !esyitEnabled() && ESYIT_ONLY_PATH.test(pathname)) {
    response = NextResponse.redirect(new URL("/overview", appUrl), 303);          // EsyIT Manage is switched off: its pages are not offered
  } else if (!isPublic && !signedIn) {
    const to = new URL(`/login?returnTo=${encodeURIComponent(pathname + search)}`, appUrl);
    response = NextResponse.redirect(to, 303);
    response.cookies.set(cookieName, "", { path: "/", maxAge: 0 });
  } else {
    response = NextResponse.next({ request: { headers: withNonce() } });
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
