import { describe, expect, it } from "vitest";
import { assertSafePath, intId } from "./api-path";

describe("backend path safety", () => {
  it.each(["/tickets", "/tickets/12", "/actions/pending", "/tenant/api-key/rotate", "/qa/summary"])("allows %s", (p) =>
    expect(assertSafePath(p)).toBe(p));

  it.each(["tickets", "/", "//evil", "/../admin/tenants", "/tickets/../admin", "/tickets/1?x=1", "/tickets/1#x",
    "http://evil.example/x", "/tickets/ 1", "/tickets/%2e%2e/admin", "/tickets/1\n", "/admin/tenants/../x", "/a.b"])(
    "rejects %j", (p) => expect(() => assertSafePath(p)).toThrow());

  it("parses ids strictly", () => {
    expect(intId("12")).toBe(12);
    for (const bad of ["", "-1", "1.5", "1e3", "abc", "../1", "1 ", "0x10", "1234567890"]) expect(intId(bad)).toBeNull();
  });
});
