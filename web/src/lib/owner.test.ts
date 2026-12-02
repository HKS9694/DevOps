import { describe, expect, it } from "vitest";
import { confirmMatches, consoleSlug, href, routeFor } from "./owner";

const SLUG = "k3p9x2m7q1w8z5c4";

describe("console path", () => {
  it("accepts only a long lowercase token and trims slashes", () => {
    expect(consoleSlug(`/${SLUG}/`)).toBe(SLUG);
    for (const bad of [undefined, "", "admin", "owner-console", "short123", "UPPERCASEUPPERCASE1", "has-dash-and-long-enough-1", "a/b/c/d/e/f/g/h/i/j"]) expect(consoleSlug(bad)).toBeNull();
  });
  it("switches the console off when the path is not set", () => {
    expect(routeFor(`/${SLUG}`, null)).toEqual({ kind: "other" });
  });
  it("maps the secret prefix to the internal route group", () => {
    expect(routeFor(`/${SLUG}`, SLUG)).toEqual({ kind: "console", rewriteTo: "/owner-console" });
    expect(routeFor(`/${SLUG}/companies/3`, SLUG)).toEqual({ kind: "console", rewriteTo: "/owner-console/companies/3" });
    expect(routeFor(`/${SLUG}/companies/`, SLUG)).toEqual({ kind: "console", rewriteTo: "/owner-console/companies" });
  });
  it("hides the internal path and ignores near misses", () => {
    expect(routeFor("/owner-console", SLUG)).toEqual({ kind: "hidden" });
    expect(routeFor("/owner-console/companies", null)).toEqual({ kind: "hidden" });
    expect(routeFor(`/${SLUG}x`, SLUG)).toEqual({ kind: "other" });
    expect(routeFor("/", SLUG)).toEqual({ kind: "other" });
  });
  it("builds links under the prefix", () => expect(href(SLUG, "/new")).toBe(`/${SLUG}/new`));
});

describe("typed confirmation", () => {
  it("needs the company name", () => {
    expect(confirmMatches(" acme ltd ", "Acme Ltd")).toBe(true);
    expect(confirmMatches("acme", "Acme Ltd")).toBe(false);
    expect(confirmMatches("", "")).toBe(false);
  });
});
