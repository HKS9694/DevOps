import { EncryptJWT, jwtDecrypt } from "jose";

/**
 * Sealed (encrypted + authenticated) values for cookies: JWE "dir" + A256GCM, bound to a purpose
 * (`aud`) so a login-transaction cookie can never be replayed as a session cookie or vice versa.
 */
export type Purpose = "session" | "oidc-tx" | "tenant";

/** Cookies are limited to ~4 KB including name and attributes; refuse to emit anything near it. */
export const MAX_COOKIE_VALUE_BYTES = 3800;

async function key(secret: string): Promise<Uint8Array> {
  if (secret.length < 32) throw new Error("AUTH_SECRET must be at least 32 characters");
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret)));
}

export async function seal(
  payload: Record<string, unknown>,
  secret: string,
  purpose: Purpose,
  ttlSeconds: number,
): Promise<string> {
  const token = await new EncryptJWT(payload)
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuedAt()
    .setAudience(purpose)
    .setExpirationTime(`${Math.max(1, Math.floor(ttlSeconds))}s`)
    .encrypt(await key(secret));
  if (new TextEncoder().encode(token).length > MAX_COOKIE_VALUE_BYTES) {
    throw new Error("sealed value too large for a cookie");
  }
  return token;
}

/** Returns the payload, or null for anything wrong (tampered, expired, wrong purpose, bad key). */
export async function unseal<T extends Record<string, unknown>>(
  token: string | undefined,
  secret: string,
  purpose: Purpose,
): Promise<T | null> {
  if (!token || token.length > MAX_COOKIE_VALUE_BYTES) return null;
  try {
    const { payload } = await jwtDecrypt(token, await key(secret), {
      audience: purpose,
      keyManagementAlgorithms: ["dir"],
      contentEncryptionAlgorithms: ["A256GCM"],
    });
    return payload as unknown as T;
  } catch {
    return null;
  }
}
