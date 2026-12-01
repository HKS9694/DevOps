/** Public JSON endpoints accept only a real JSON content type. A cross-site HTML form can only send form
 *  types (or text/plain) without a CORS preflight, so refusing them stops form-based abuse. */
export function isJsonContentType(value: string | null): boolean {
  return /^application\/json(\s*;.*)?$/i.test((value ?? "").trim());
}
