import { afterEach, describe, expect, it } from "vitest";
import { ESYIT_ONLY_PATH, esyitEnabled } from "./features";

describe("EsyIT Manage switch", () => {
  const was = process.env.ESYIT_MANAGE_ENABLED;
  afterEach(() => { if (was === undefined) delete process.env.ESYIT_MANAGE_ENABLED; else process.env.ESYIT_MANAGE_ENABLED = was; });

  it("is on unless set to exactly false", () => {
    delete process.env.ESYIT_MANAGE_ENABLED;
    expect(esyitEnabled()).toBe(true);
    for (const v of ["true", "", "0", "no", "FALSE", " false"]) { process.env.ESYIT_MANAGE_ENABLED = v; expect(esyitEnabled()).toBe(true); }
    process.env.ESYIT_MANAGE_ENABLED = "false";
    expect(esyitEnabled()).toBe(false);
  });
  it("names only the helpdesk pages, never Settings or a security page", () => {
    for (const p of ["/tickets", "/tickets/12", "/qa"]) expect(ESYIT_ONLY_PATH.test(p)).toBe(true);
    for (const p of ["/settings", "/approvals", "/overview", "/cloud", "/ticketsx", "/alerts", "/"]) expect(ESYIT_ONLY_PATH.test(p)).toBe(false);
  });
});
