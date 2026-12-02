import { describe, expect, it } from "vitest";
import { azureBody, azureCliSteps, azureReasonText, parseSubscriptions } from "./azure";
import { money, savingsLine } from "./watchdog";

const SUB = "11111111-1111-1111-1111-111111111111";
const SUB2 = "22222222-2222-2222-2222-222222222222";
const DIR = "33333333-3333-3333-3333-333333333333";
const APP = "44444444-4444-4444-4444-444444444444";

function form(entries: [string, string][]): FormData {
  const f = new FormData();
  for (const [k, v] of entries) f.append(k, v);
  return f;
}
const ok: [string, string][] = [["directory_id", DIR], ["client_id", APP.toUpperCase()], ["subscription_ids", `${SUB}, ${SUB2}`], ["client_secret", "s3cret-value"]];

describe("parseSubscriptions", () => {
  it("accepts commas, spaces and semicolons, lowercases and de-duplicates", () => {
    expect(parseSubscriptions(`${SUB.toUpperCase()}; ${SUB2} ${SUB}`)).toEqual([SUB, SUB2]);
  });
  it.each(["", "x", `${SUB}, nope`, `${SUB}/../x`, Array.from({ length: 6 }, (_, i) => `${i}1111111-1111-1111-1111-111111111111`).join(",")])("rejects %j", (v) => {
    expect(parseSubscriptions(v)).toBeNull();
  });
});

describe("azureBody", () => {
  it("builds the request, normalising ids, and sends the secret only when one was typed", () => {
    expect(azureBody(form(ok), false)).toEqual({ body: { directory_id: DIR, client_id: APP, subscription_ids: [SUB, SUB2], client_secret: "s3cret-value" } });
    const keep = azureBody(form(ok.filter(([k]) => k !== "client_secret")), true);
    expect(keep).toEqual({ body: { directory_id: DIR, client_id: APP, subscription_ids: [SUB, SUB2] } });
    expect(JSON.stringify(keep)).not.toContain("client_secret");
  });
  it("accepts a domain as the directory", () => {
    expect(azureBody(form(ok.map(([k, v]) => (k === "directory_id" ? [k, "contoso.onmicrosoft.com"] : [k, v]))), false)).toHaveProperty("body");
  });
  it("refuses mistakes with a notice code, before calling the backend", () => {
    const set = (k: string, v: string) => form(ok.map(([a, b]) => (a === k ? [a, v] : [a, b])));
    expect(azureBody(set("directory_id", "not a guid"), false)).toEqual({ error: "az_bad_directory" });
    expect(azureBody(set("client_id", "nope"), false)).toEqual({ error: "az_bad_client" });
    expect(azureBody(set("subscription_ids", "x"), false)).toEqual({ error: "az_bad_subscriptions" });
    expect(azureBody(set("client_secret", ""), false)).toEqual({ error: "az_no_secret" });
    expect(azureBody(set("client_secret", "x".repeat(401)), false)).toEqual({ error: "az_bad_secret" });
  });
});

describe("wording", () => {
  it("explains reason codes in plain words without echoing unknown text", () => {
    expect(azureReasonText("allows:*")).toContain("more than read-only");
    expect(azureReasonText("data_access")).toContain("read data");
    expect(azureReasonText("missing_reader")).toContain("Reader");
    expect(azureReasonText("auth_failed")).toContain("client secret");
    expect(azureReasonText("azure_403:AuthorizationFailed")).toContain("403 AuthorizationFailed");
    expect(azureReasonText("<script>alert(1)</script>")).toBe("The check could not be completed.");
  });
  it("shows the three read-only roles and nothing that can change a subscription", () => {
    const steps = azureCliSteps(SUB).join("\n");
    for (const role of ["Reader", "Security Reader", "Cost Management Reader"]) expect(steps).toContain(`--role "${role}"`);
    expect(steps).not.toMatch(/Contributor|Owner|User Access/i);
    expect(azureCliSteps("not a guid").join("\n")).toContain("<subscription-id>");
  });
});

describe("money", () => {
  it("shows an amount in its own currency and never converts or adds across currencies", () => {
    expect(money(800, "USD")).toBe("$8.00");
    expect(money(1200, "GBP")).toBe("GBP 12.00");
    expect(money(1200, "<b>")).toBe("$12.00");
    expect(money(null, "GBP")).toBe("");
    expect(savingsLine({ USD: 800, GBP: 1500 })).toBe("GBP 15.00 + $8.00");
    expect(savingsLine({})).toBe("$0.00");
    expect(savingsLine(undefined)).toBe("$0.00");
  });
});
