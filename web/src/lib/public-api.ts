import "server-only";

/**
 * The public free-scan calls. No cookies or tokens of ours are sent, only the visitor's address in
 * X-Forwarded-For (taken from the right-most entry set by our own edge proxy), so the backend's
 * per-visitor limits do not all collapse onto this server. The backend must only be reachable from
 * here when FREE_SCAN_TRUST_XFF=1 is set there. Errors map to a few fixed messages.
 */
const MESSAGES: Record<number, string> = {
  404: "This link is invalid or has expired. Start again to get a new one.",
  422: "Please check what you entered and tick the consent box.",
  429: "Too many requests. Please try again later.",
};

export function clientIp(forwardedFor: string | null): string | undefined {
  const last = (forwardedFor ?? "").split(",").pop()?.trim();
  return last && /^[0-9a-fA-F:.]{3,45}$/.test(last) ? last : undefined;
}

export type PublicPath = "/public/free-scan" | "/public/free-scan/verify" | "/public/enquiry";

export async function publicCall(path: PublicPath, body: unknown, ip?: string) {
  const base = (process.env.BACKEND_URL ?? "").replace(/\/$/, "");
  if (!base) return { status: 503, message: "This service is not available right now." };
  try {
    const res = await fetch(base + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", ...(ip ? { "X-Forwarded-For": ip } : {}) },
      body: JSON.stringify(body),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (res.ok) return { status: res.status, data: (await res.json()) as unknown };
    return { status: res.status, message: MESSAGES[res.status] ?? "This service is not available right now. Please try again later." };
  } catch {
    return { status: 503, message: "This service is not available right now. Please try again later." };
  }
}
