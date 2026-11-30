import { describe, expect, it } from "vitest";
import { safeReturnTo } from "./safe-redirect";

describe("safeReturnTo", () => {
  it.each([
    ["/tickets", "/tickets"],
    ["/tickets?status=open&q=a%20b", "/tickets?status=open&q=a%20b"],
    ["/tickets/12", "/tickets/12"],
    ["/%2f%2fevil.com", "/%2f%2fevil.com"], // encoded slashes stay inside our site
    ["/a/../../evil.example", "/evil.example"], // normalises to a path on our own site
  ])("keeps %s", (input, out) => expect(safeReturnTo(input)).toBe(out));

  it.each([
    "https://evil.example/",
    "http://evil.example",
    "//evil.example",
    "///evil.example",
    "/\\evil.example",
    "\\\\evil.example",
    "javascript:alert(1)",
    "data:text/html,x",
    "tickets",
    "",
    "/..//evil.example",     // normalises to //evil.example
    "/ok\nSet-Cookie: x=1",
    "/ok\r\n",
    "/a\\b",
    "/" + "a".repeat(600),
    "/auth/login",
    "/auth/callback?code=1",
    "/login",
  ])("rejects %j", (input) => expect(safeReturnTo(input)).toBe("/"));

  it("handles missing input and custom fallback", () => {
    expect(safeReturnTo(null)).toBe("/");
    expect(safeReturnTo(undefined, "/tickets")).toBe("/tickets");
    expect(safeReturnTo("//x", "/tickets")).toBe("/tickets");
  });
});
