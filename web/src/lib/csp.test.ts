import { describe, expect, it } from "vitest";
import { buildCsp, securityHeaders } from "./csp";

describe("CSP and security headers", () => {
  it("requires the nonce for scripts and forbids framing and plugins", () => {
    const csp = buildCsp("abc123", { dev: false, https: true });
    expect(csp).toContain("script-src 'self' 'nonce-abc123' 'strict-dynamic'");
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
    expect(csp).not.toContain("unsafe-eval");
    for (const d of ["frame-ancestors 'none'", "object-src 'none'", "base-uri 'self'", "default-src 'self'", "connect-src 'self'"]) {
      expect(csp).toContain(d);
    }
    expect(csp).toContain("upgrade-insecure-requests");
  });

  it("only allows eval in development", () => {
    expect(buildCsp("n", { dev: true, https: false })).toContain("'unsafe-eval'");
    expect(buildCsp("n", { dev: false, https: false })).not.toContain("'unsafe-eval'");
    expect(buildCsp("n", { dev: false, https: false })).not.toContain("upgrade-insecure-requests");
  });

  it("lets the logout form post to the IdP origin and nowhere else", () => {
    const csp = buildCsp("n", { dev: false, https: true, formActionExtra: ["https://idp.example"] });
    expect(csp).toContain("form-action 'self' https://idp.example");
  });

  it("sets hardening headers; HSTS only over https; nothing cacheable", () => {
    const h = securityHeaders(true);
    expect(h["X-Content-Type-Options"]).toBe("nosniff");
    expect(h["X-Frame-Options"]).toBe("DENY");
    expect(h["Cache-Control"]).toBe("no-store");
    expect(h["Strict-Transport-Security"]).toBeDefined();
    expect(securityHeaders(false)["Strict-Transport-Security"]).toBeUndefined();
  });
});
