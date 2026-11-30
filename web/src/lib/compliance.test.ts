import { describe, expect, it } from "vitest";
import { CONTROL_ID, cleanFramework, formatBytes, pickFrameworks, suggestionText } from "./compliance";
import { sameOrigin } from "./same-origin";

describe("helpers", () => {
  it("keeps only known frameworks", () => {
    expect(cleanFramework("gdpr", ["gdpr", "india"])).toBe("gdpr");
    expect(cleanFramework(["india", "x"], ["gdpr", "india"])).toBe("india");
    expect(cleanFramework("../admin", ["gdpr"])).toBe("");
    expect(cleanFramework(undefined, ["gdpr"])).toBe("");
    expect(pickFrameworks(["india", "evil", "india", "gdpr"], ["gdpr", "india"])).toEqual(["india", "gdpr"]);
  });
  it("control ids are safe path segments", () => {
    expect(CONTROL_ID.test("acc-mfa")).toBe(true);
    for (const bad of ["../x", "a/b", "A", "x y", "", "a".repeat(60)]) expect(CONTROL_ID.test(bad)).toBe(false);
  });
  it("formats sizes and explains suggestions", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(suggestionText({ control_id: "a", source: "mfa", suggested: "partly", detail: "45 of 50.", available: true, reason: null })).toBe("Suggested: Partly. 45 of 50.");
    expect(suggestionText({ control_id: "a", source: "mfa", suggested: null, detail: "", available: false, reason: "cloud_watchdog_not_ready" })).toContain("Cloud Watchdog");
    expect(suggestionText({ control_id: "a", source: "mfa", suggested: null, detail: "", available: false, reason: "fake_failure" })).toContain("could not be checked");
  });
});

describe("same-origin check", () => {
  it("accepts only the app's own origin", () => {
    expect(sameOrigin("https://app.example.com", "https://app.example.com/")).toBe(true);
    expect(sameOrigin("https://evil.example.com", "https://app.example.com")).toBe(false);
    expect(sameOrigin("https://app.example.com.evil.com", "https://app.example.com")).toBe(false);
    expect(sameOrigin("http://app.example.com", "https://app.example.com")).toBe(false);
    expect(sameOrigin(null, "https://app.example.com")).toBe(false);
    expect(sameOrigin("null", "https://app.example.com")).toBe(false);
    expect(sameOrigin("not a url", "https://app.example.com")).toBe(false);
  });
});
