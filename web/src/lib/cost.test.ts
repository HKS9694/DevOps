import { describe, expect, it } from "vitest";
import { accountLabel, amount, lineAmount } from "./cost";

describe("cost wording", () => {
  it("formats amounts and never turns unknown into zero", () => {
    expect(amount(1234.5)).toBe("$1,234.50");
    expect(amount(0)).toBe("$0.00");
    expect(amount(5, "GBP")).toBe("£5.00");
    expect(amount(5, "AUD")).toBe("AUD 5.00");
    expect(amount(null)).toBe("Not available");
    expect(lineAmount({ service: "s", region: "r", count: 1, monthly: null, basis: "", items: [] })).toBe("Price unknown");
    expect(lineAmount({ service: "s", region: "r", count: 1, monthly: 3.65, basis: "", items: [] })).toBe("$3.65");
  });
  it("shortens long account ids", () => {
    expect(accountLabel({ provider_label: "AWS", account: "123456789012" })).toBe("AWS · 123456789012");
    expect(accountLabel({ provider_label: "Azure", account: "11111111-1111-1111-1111-111111111111" })).toBe("Azure · 11111111…");
    expect(accountLabel({ provider_label: "AWS", account: "" })).toBe("AWS");
  });
});
