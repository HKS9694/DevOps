import "server-only";

/** Server-side settings, read lazily so `next build` does not need them. Nothing here is public. */
function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

export function config() {
  const appUrl = required("APP_URL").replace(/\/$/, "");
  return {
    appUrl,
    https: appUrl.startsWith("https://"),
    authSecret: required("AUTH_SECRET"),
    backendUrl: required("BACKEND_URL").replace(/\/$/, ""),
    issuer: required("OIDC_ISSUER"),
    clientId: required("OIDC_CLIENT_ID"),
    clientSecret: process.env.OIDC_CLIENT_SECRET || undefined, // public client + PKCE if unset
    scope: process.env.OIDC_SCOPE || "openid profile email",
    /** Allow a plain-http IdP. Local development and tests only. */
    insecureHttp: process.env.OIDC_INSECURE_HTTP === "true",
  };
}
