import "server-only";
import { redirect } from "next/navigation";
import { assertSafePath } from "./api-path";
import { config } from "./config";
import { readSession } from "./session";

/**
 * The only way the web app talks to the API. Runs on the server: the access token is attached
 * here and never reaches page scripts. Browser cookies are never forwarded; the tenant header is
 * only sent for staff, from a value the caller has already validated against /me.
 */
export class ApiError extends Error {
  constructor(public status: number, public code: string) {
    super(`${status} ${code}`);
  }
}

type Opts = {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  query?: Record<string, string | number | undefined>;
  body?: unknown;
  tenantId?: number | null;
  returnTo?: string;
};

export async function api<T>(path: string, opts: Opts = {}): Promise<{ data: T; headers: Headers }> {
  const session = await readSession();
  if (!session) redirect(`/auth/login${opts.returnTo ? `?returnTo=${encodeURIComponent(opts.returnTo)}` : ""}`);
  const url = new URL(config().backendUrl + assertSafePath(path));
  for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
  const headers: Record<string, string> = { Authorization: `Bearer ${session.accessToken}`, Accept: "application/json" };
  if (opts.tenantId) headers["X-Tenant-Id"] = String(opts.tenantId);
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(url, {
      method: opts.method ?? "GET",
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new ApiError(502, "backend_unavailable");
  }
  if (res.status >= 500) throw new ApiError(502, "backend_unavailable");
  if (!res.ok) {
    let code = "error";
    try {
      const j = (await res.json()) as { detail?: unknown };
      if (typeof j.detail === "string") code = j.detail.slice(0, 100);
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401 && code === "reauth_required") throw new ApiError(401, code);
    if (res.status === 401) redirect(`/auth/login${opts.returnTo ? `?returnTo=${encodeURIComponent(opts.returnTo)}` : ""}`);
    throw new ApiError(res.status, code);
  }
  return { data: (await res.json()) as T, headers: res.headers };
}
