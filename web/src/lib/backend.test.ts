import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const redirects: string[] = [];
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    redirects.push(to);
    throw new Error(`NEXT_REDIRECT:${to}`);
  },
}));
let session: { accessToken: string } | null = { accessToken: "tok-123" };
vi.mock("./session", () => ({ readSession: async () => session }));
vi.mock("./config", () => ({ config: () => ({ backendUrl: "http://backend.test" }) }));

import { api, ApiError } from "./backend";

const fetchMock = vi.fn();
beforeEach(() => {
  redirects.length = 0;
  session = { accessToken: "tok-123" };
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

const ok = (body: unknown, init: ResponseInit = {}) => new Response(JSON.stringify(body), { status: 200, ...init });

describe("api()", () => {
  it("sends only the bearer token: no cookies, no tenant header for client users", async () => {
    fetchMock.mockResolvedValue(ok([{ id: 1 }], { headers: { "X-Total-Count": "1" } }));
    const r = await api<{ id: number }[]>("/tickets", { query: { status: "open", q: undefined, limit: 25 } });
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe("http://backend.test/tickets?status=open&limit=25");
    expect(init.headers).toEqual({ Authorization: "Bearer tok-123", Accept: "application/json" });
    expect(init.cache).toBe("no-store");
    expect(init.redirect).toBe("error");
    expect(r.data).toEqual([{ id: 1 }]);
    expect(r.headers.get("X-Total-Count")).toBe("1");
  });

  it("adds X-Tenant-Id only when a tenant is supplied", async () => {
    fetchMock.mockResolvedValue(ok({}));
    await api("/qa/summary", { tenantId: 7 });
    expect(fetchMock.mock.calls[0][1].headers["X-Tenant-Id"]).toBe("7");
  });

  it("refuses unsafe paths before any request is made", async () => {
    for (const p of ["/tickets/../admin/tenants", "http://evil.example/x", "/tickets?x=1"]) {
      await expect(api(p)).rejects.toThrow(/unsafe/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends JSON bodies with the right method", async () => {
    fetchMock.mockResolvedValue(ok({ status: "done" }));
    await api("/actions/3/decision", { method: "POST", body: { approve: true } });
    const init = fetchMock.mock.calls[0][1];
    expect(init.method).toBe("POST");
    expect(init.body).toBe('{"approve":true}');
    expect(init.headers["Content-Type"]).toBe("application/json");
  });

  it("without a session it redirects to sign-in and does not call the API", async () => {
    session = null;
    await expect(api("/tickets", { returnTo: "/tickets?x=1" })).rejects.toThrow("NEXT_REDIRECT");
    expect(redirects).toEqual(["/auth/login?returnTo=%2Ftickets%3Fx%3D1"]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("a rejected token (401) sends the user back through sign-in", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: "invalid_token" }), { status: 401 }));
    await expect(api("/tickets", { returnTo: "/tickets" })).rejects.toThrow("NEXT_REDIRECT");
    expect(redirects[0]).toContain("/auth/login");
  });

  it("surfaces reauth_required to the caller instead of looping", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: "reauth_required" }), { status: 401 }));
    await expect(api("/tenant/api-key/rotate", { method: "POST" })).rejects.toMatchObject({ status: 401, code: "reauth_required" });
    expect(redirects).toEqual([]);
  });

  it.each([[403, "access_denied"], [404, "ticket not found"], [409, "action already done"], [410, "approval expired"], [422, "unknown status"]])(
    "maps %i to an ApiError carrying only the backend's short code", async (status, detail) => {
      fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail, trace: "SECRET-STACK" }), { status }));
      const err = await api("/tickets/1").catch((e) => e);
      expect(err).toBeInstanceOf(ApiError);
      expect(err).toMatchObject({ status, code: detail });
      expect(String(err.message)).not.toContain("SECRET-STACK");
    });

  it("treats 5xx, network failures and timeouts as backend_unavailable", async () => {
    fetchMock.mockResolvedValueOnce(new Response("boom", { status: 500 }));
    await expect(api("/tickets")).rejects.toMatchObject({ status: 502, code: "backend_unavailable" });
    fetchMock.mockRejectedValueOnce(new TypeError("fetch failed"));
    await expect(api("/tickets")).rejects.toMatchObject({ status: 502, code: "backend_unavailable" });
    fetchMock.mockRejectedValueOnce(new DOMException("timeout", "TimeoutError"));
    await expect(api("/tickets")).rejects.toMatchObject({ status: 502 });
  });

  it("ignores non-JSON error bodies", async () => {
    fetchMock.mockResolvedValue(new Response("<html>nope</html>", { status: 403 }));
    await expect(api("/tickets")).rejects.toMatchObject({ status: 403, code: "error" });
  });
});
