import { describe, expect, it } from "vitest";
import { ESYIT_ONLY_PATH, esyitEnabled } from "./features";

describe("EsyIT Manage is not part of this application any more", () => {
  it("is never enabled", () => expect(esyitEnabled()).toBe(false));
  it("names only the old helpdesk addresses, never Approvals, Settings or a security page", () => {
    for (const p of ["/tickets", "/tickets/12", "/qa"]) expect(ESYIT_ONLY_PATH.test(p)).toBe(true);
    for (const p of ["/settings", "/approvals", "/overview", "/cloud", "/ticketsx", "/alerts", "/"]) expect(ESYIT_ONLY_PATH.test(p)).toBe(false);
  });
});
