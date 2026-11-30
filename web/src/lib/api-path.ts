/**
 * Backend paths are built from fixed route names plus ids that come from the URL. Only plain path
 * segments are allowed, so an id such as `../admin/tenants` can never reach another endpoint.
 */
const SAFE = /^\/[A-Za-z0-9_-]+(\/[A-Za-z0-9_-]+)*$/;

export function assertSafePath(path: string): string {
  if (!SAFE.test(path)) throw new Error("unsafe backend path");
  return path;
}

export function intId(value: string): number | null {
  return /^[0-9]{1,9}$/.test(value) ? Number(value) : null;
}
