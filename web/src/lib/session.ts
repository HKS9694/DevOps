import "server-only";
import { cookies } from "next/headers";
import { config } from "./config";
import { seal, unseal } from "./seal";

/**
 * The browser session: a sealed (encrypted) httpOnly cookie holding only the short-lived access
 * token. It is never readable by page scripts, there is no refresh token, and when it expires the
 * user simply signs in again (a silent redirect while their IdP session lives).
 */
export type Session = { accessToken: string };

export function sessionCookieName(): string {
  return config().https ? "__Host-it_session" : "it_session";
}

export function cookieOptions(maxAge: number) {
  return { httpOnly: true, secure: config().https, sameSite: "lax" as const, path: "/", maxAge };
}

export async function readSession(): Promise<Session | null> {
  const store = await cookies();
  const c = config();
  const data = await unseal<{ at?: string }>(store.get(sessionCookieName())?.value, c.authSecret, "session");
  return data?.at ? { accessToken: data.at } : null;
}

export async function writeSession(accessToken: string, expiresInSeconds: number): Promise<void> {
  const c = config();
  const ttl = Math.min(Math.max(Math.floor(expiresInSeconds), 30), 3600);
  const value = await seal({ at: accessToken }, c.authSecret, "session", ttl);
  (await cookies()).set(sessionCookieName(), value, cookieOptions(ttl));
}

export async function clearSession(): Promise<void> {
  (await cookies()).set(sessionCookieName(), "", { ...cookieOptions(0), maxAge: 0 });
}
