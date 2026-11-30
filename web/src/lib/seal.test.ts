import { afterEach, describe, expect, it, vi } from "vitest";
import { MAX_COOKIE_VALUE_BYTES, seal, unseal } from "./seal";

const SECRET = "a-very-long-test-secret-of-at-least-32-chars!";

afterEach(() => vi.useRealTimers());

describe("seal / unseal", () => {
  it("round-trips and hides the content", async () => {
    const token = await seal({ at: "SECRET-ACCESS-TOKEN" }, SECRET, "session", 60);
    expect(token).not.toContain("SECRET-ACCESS-TOKEN");
    expect(Buffer.from(token.split(".")[3] ?? "", "base64url").toString("latin1")).not.toContain("SECRET");
    expect((await unseal<{ at: string }>(token, SECRET, "session"))?.at).toBe("SECRET-ACCESS-TOKEN");
  });

  it("rejects a value sealed for another purpose (no cookie confusion)", async () => {
    const tx = await seal({ at: "x" }, SECRET, "oidc-tx", 60);
    expect(await unseal(tx, SECRET, "session")).toBeNull();
    const tenant = await seal({ t: 1 }, SECRET, "tenant", 60);
    expect(await unseal(tenant, SECRET, "session")).toBeNull();
  });

  it("rejects the wrong secret, tampering, garbage and empty input", async () => {
    const token = await seal({ at: "x" }, SECRET, "session", 60);
    expect(await unseal(token, SECRET + "x", "session")).toBeNull();
    const parts = token.split(".");
    parts[3] = parts[3].slice(0, -2) + (parts[3].endsWith("AA") ? "BB" : "AA");
    expect(await unseal(parts.join("."), SECRET, "session")).toBeNull();
    for (const junk of ["", undefined, "not-a-jwe", "a.b.c.d.e", "x".repeat(5000)]) {
      expect(await unseal(junk, SECRET, "session")).toBeNull();
    }
  });

  it("expires", async () => {
    vi.useFakeTimers();
    const token = await seal({ at: "x" }, SECRET, "session", 30);
    expect(await unseal(token, SECRET, "session")).not.toBeNull();
    vi.advanceTimersByTime(31_000);
    expect(await unseal(token, SECRET, "session")).toBeNull();
  });

  it("refuses weak secrets and values too big for a cookie", async () => {
    await expect(seal({ at: "x" }, "short", "session", 60)).rejects.toThrow(/32/);
    await expect(unseal("x", "short", "session")).resolves.toBeNull();
    await expect(seal({ at: "x".repeat(MAX_COOKIE_VALUE_BYTES) }, SECRET, "session", 60)).rejects.toThrow(/too large/);
  });
});
