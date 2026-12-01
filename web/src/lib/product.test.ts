import { describe, expect, it } from "vitest";
import { landingFor, productBySlug, productOf } from "./product";

describe("product helpers", () => {
  it("sorts dashboard paths into their product", () => {
    for (const p of ["/tickets", "/tickets/12", "/approvals", "/qa", "/settings"]) expect(productOf(p)).toBe("esyit");
    for (const p of ["/overview", "/security", "/cloud", "/compliance/3", "/shadow-ai", "/keys", "/backups", "/agents?x=1"]) expect(productOf(p)).toBe("secure");
    for (const p of ["/", "/contact", "/products/esyit-manage", "/ticketsx", "/login", ""]) expect(productOf(p)).toBeNull();
  });
  it("finds a product by its slug only", () => {
    expect(productBySlug("esyit-manage")).toBe("esyit");
    expect(productBySlug("esysecure-watch")).toBe("secure");
    expect(productBySlug("../admin")).toBeNull();
  });
  it("lands on the page asked for only when it belongs to the product being signed in to", () => {
    expect(landingFor("esyit", "/approvals")).toBe("/approvals");
    expect(landingFor("esyit", "/overview")).toBe("/tickets");
    expect(landingFor("secure", "/")).toBe("/overview");
    expect(landingFor("secure", null)).toBe("/overview");
    expect(landingFor("secure", "/cloud")).toBe("/cloud");
  });
});
