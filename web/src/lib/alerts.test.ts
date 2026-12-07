import { describe, expect, it } from "vitest";
import { destinationBody, reasonText, ruleSummary, type KindSpec } from "./alerts";

const KINDS: KindSpec[] = [{ key: "jira", label: "Jira Cloud", group: "ticket", fields: [
  { name: "site_url", label: "Site", secret: false, required: true, default: "", kind: "url", choices: [], help: "" },
  { name: "api_token", label: "Token", secret: true, required: true, default: "", kind: "text", choices: [], help: "" }] }];

function form(entries: [string, string][]) {
  const fd = new FormData();
  for (const [k, v] of entries) fd.append(k, v);
  return fd;
}

describe("alerts", () => {
  it("builds the API body from the form and ignores fields the kind does not have", () => {
    const b = destinationBody(form([["kind", "jira"], ["name", "  Board "], ["cfg_site_url", " https://a.atlassian.net "], ["cfg_api_token", ""], ["cfg_evil", "x"],
      ["modules", "cloud"], ["modules", "keys"], ["min_severity", "critical"], ["enabled", "on"]]), KINDS);
    expect(b).toEqual({ kind: "jira", name: "Board", config: { site_url: "https://a.atlassian.net", api_token: "" }, min_severity: "critical", modules: ["cloud", "keys"], enabled: true });
  });
  it("defaults to high and treats a missing checkbox as paused", () => {
    const b = destinationBody(form([["kind", "jira"], ["name", "x"]]), KINDS);
    expect(b.min_severity).toBe("high");
    expect(b.enabled).toBe(false);
    expect(b.modules).toEqual([]);
  });
  it("describes a rule and a reason in plain words", () => {
    expect(ruleSummary({ modules: ["cloud", "keys"], min_severity: "high" })).toBe("Cloud Watchdog, API keys · High and above");
    expect(reasonText("auth_failed")).toMatch(/refused our login/);
    expect(reasonText("zzz")).toBe("That did not work.");
    expect(reasonText(null)).toBe("");
  });
});
