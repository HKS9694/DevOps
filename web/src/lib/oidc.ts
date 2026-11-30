import "server-only";
import * as client from "openid-client";
import { config } from "./config";
import { safeReturnTo } from "./safe-redirect";
import { seal, unseal } from "./seal";

/**
 * Authorization-code flow with PKCE (S256), state and nonce, via openid-client. The redirect URI is
 * built from APP_URL, never from the request's Host header. The transaction (state, nonce, PKCE
 * verifier, return path) lives in a short-lived sealed cookie scoped to /auth.
 */
const TX_TTL = 600;
export const TX_COOKIE = "it_oidc_tx";

let cached: { at: number; cfg: client.Configuration } | null = null;

async function oidcConfig(): Promise<client.Configuration> {
  if (cached && Date.now() - cached.at < 300_000) return cached.cfg;
  const c = config();
  const cfg = await client.discovery(
    new URL(c.issuer),
    c.clientId,
    undefined,
    c.clientSecret ? client.ClientSecretPost(c.clientSecret) : client.None(),
    c.insecureHttp ? { execute: [client.allowInsecureRequests] } : undefined,
  );
  cached = { at: Date.now(), cfg };
  return cfg;
}

export function redirectUri(): string {
  return `${config().appUrl}/auth/callback`;
}

type Tx = { state: string; nonce: string; verifier: string; returnTo: string };

export async function startLogin(returnTo: string | null, opts: { fresh?: boolean } = {}) {
  const c = config();
  const cfg = await oidcConfig();
  const verifier = client.randomPKCECodeVerifier();
  const tx: Tx = {
    state: client.randomState(),
    nonce: client.randomNonce(),
    verifier,
    returnTo: safeReturnTo(returnTo, "/"),
  };
  const params: Record<string, string> = {
    redirect_uri: redirectUri(),
    scope: c.scope,
    code_challenge: await client.calculatePKCECodeChallenge(verifier),
    code_challenge_method: "S256",
    state: tx.state,
    nonce: tx.nonce,
  };
  if (opts.fresh) Object.assign(params, { prompt: "login", max_age: "0" }); // re-authentication
  return {
    url: client.buildAuthorizationUrl(cfg, params).href,
    txCookie: await seal(tx, c.authSecret, "oidc-tx", TX_TTL),
    txMaxAge: TX_TTL,
  };
}

export type LoginResult = { accessToken: string; expiresIn: number; returnTo: string };

/** Completes the flow. Throws on any mismatch (state, nonce, PKCE, signature, error response). */
export async function finishLogin(callbackQuery: string, txCookie: string | undefined): Promise<LoginResult> {
  const c = config();
  const tx = await unseal<Tx>(txCookie, c.authSecret, "oidc-tx");
  if (!tx) throw new Error("login transaction missing or expired");
  const cfg = await oidcConfig();
  const current = new URL(`${redirectUri()}${callbackQuery}`); // our URL + the IdP's query only
  const tokens = await client.authorizationCodeGrant(cfg, current, {
    pkceCodeVerifier: tx.verifier,
    expectedState: tx.state,
    expectedNonce: tx.nonce,
    idTokenExpected: true,
  });
  return {
    accessToken: tokens.access_token,
    expiresIn: tokens.expires_in ?? 300,
    returnTo: safeReturnTo(tx.returnTo, "/"),
  };
}

/** Where to send the browser to end the IdP session too, if the IdP supports it. */
export async function endSessionUrl(): Promise<string | null> {
  try {
    const cfg = await oidcConfig();
    if (!cfg.serverMetadata().end_session_endpoint) return null;
    return client.buildEndSessionUrl(cfg, {
      client_id: config().clientId,
      post_logout_redirect_uri: `${config().appUrl}/login?signedout=1`,
    }).href;
  } catch {
    return null;
  }
}
