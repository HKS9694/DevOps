import { describe, expect, it } from "vitest";
import { isJsonContentType } from "./json-request";

describe("isJsonContentType", () => {
  it("accepts JSON, with or without parameters", () => {
    for (const v of ["application/json", "Application/JSON", "application/json; charset=utf-8", " application/json "]) expect(isJsonContentType(v)).toBe(true);
  });
  it("refuses what a cross-site form can send, and anything else", () => {
    for (const v of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/jsonp", "application/json-patch+json", "", null]) expect(isJsonContentType(v)).toBe(false);
  });
});
