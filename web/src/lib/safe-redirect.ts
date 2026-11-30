/**
 * Where to send the user after login. Only same-site relative paths are accepted: anything that
 * could leave the site (absolute URLs, `//host`, `/\host`, control characters) falls back to "/".
 * Auth endpoints are excluded so a crafted link cannot create a login loop.
 */
export function safeReturnTo(input: string | null | undefined, fallback = "/"): string {
  if (!input || input.length > 500) return fallback;
  if (!input.startsWith("/") || input.startsWith("//") || input.startsWith("/\\")) return fallback;
  if (/[\u0000-\u001f\u007f\\]/.test(input)) return fallback;
  let url: URL;
  try {
    url = new URL(input, "http://placeholder.invalid");
  } catch {
    return fallback;
  }
  if (url.origin !== "http://placeholder.invalid") return fallback;
  if (url.pathname.startsWith("/auth/") || url.pathname === "/login") return fallback;
  const result = url.pathname + url.search;
  // Normalisation can turn "/..//evil.com" into "//evil.com", which browsers treat as another site.
  if (result.startsWith("//")) return fallback;
  return result;
}
