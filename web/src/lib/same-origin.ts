/** Route handlers that change data are not covered by the framework's built-in form checks, so they
 *  accept a POST only when the browser says it came from this site (the cookie is also SameSite=Lax). */
export function sameOrigin(origin: string | null, appUrl: string): boolean {
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(appUrl).origin;
  } catch {
    return false;
  }
}
