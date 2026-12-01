import { describe, expect, it } from "vitest";
import { deploySnippet, policyFromForm } from "./shadow";

const form = (o: Record<string, string | string[]>) => {
  const f = new FormData();
  for (const [k, v] of Object.entries(o)) for (const x of Array.isArray(v) ? v : [v]) f.append(k, x);
  return f;
};
const SITES = ["chatgpt", "claude"], RULES = ["pan", "card"];
const ok = { bulk_email_threshold: "5" };

describe("policyFromForm", () => {
  it("builds the body: unchecked sites become disabled, bad actions fall back to warn", () => {
    const r = policyFromForm(form({ ...ok, enabled: "yes", site: ["chatgpt"], default_action: "mask", rule_pan: "block", rule_card: "delete", keywords: " Project Falcon \n\nproject falcon\nSecret" }), SITES, RULES);
    expect(r).toEqual({ body: { enabled: true, confirm_notice: false, sites_disabled: ["claude"], default_action: "mask",
      rule_actions: { pan: "block", card: "warn" }, keywords: ["Project Falcon", "Secret"], bulk_email_threshold: 5 } });
  });
  it("is off unless the box says yes", () => {
    const r = policyFromForm(form({ ...ok, enabled: "on" }), SITES, RULES);
    expect("body" in r && r.body.enabled).toBe(false);
  });
  it("rejects bad keywords and thresholds", () => {
    expect(policyFromForm(form({ ...ok, keywords: "a" }), SITES, RULES)).toEqual({ error: "keyword_length" });
    expect(policyFromForm(form({ ...ok, keywords: "x".repeat(65) }), SITES, RULES)).toEqual({ error: "keyword_length" });
    expect(policyFromForm(form({ ...ok, keywords: Array.from({ length: 51 }, (_, i) => `word${i}`).join("\n") }), SITES, RULES)).toEqual({ error: "keyword_count" });
    for (const t of ["1", "101", "x", "2.5", ""]) expect(policyFromForm(form({ bulk_email_threshold: t }), SITES, RULES)).toEqual({ error: "threshold" });
  });
});

it("the deployment snippet never contains a real token unless one is passed", () => {
  expect(deploySnippet()).toContain("<ENROLMENT TOKEN>");
  expect(JSON.parse(deploySnippet("ext_abc")).ExtensionSettings).toBeTruthy();
});
