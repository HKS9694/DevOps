import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { AWS_TEMPLATE } from "./aws-template";
import { cleanCloudFilters, dollars, parseRegions, reasonText } from "./watchdog";

describe("template", () => {
  it("is identical to the documented template and contains no secrets or write actions", () => {
    const doc = fs.readFileSync(path.join(import.meta.dirname, "../../../docs/aws-readonly-role.yaml"), "utf8");
    expect(AWS_TEMPLATE).toBe(doc);
    expect(AWS_TEMPLATE).toContain("sts:ExternalId");
    const actions = [...AWS_TEMPLATE.matchAll(/^\s+- ([a-z0-9-]+:[A-Za-z*]+)$/gm)].map((m) => m[1]);
    expect(actions.length).toBeGreaterThan(5);
    for (const a of actions) expect(a).toMatch(/:(Get|List|Describe|SimulatePrincipalPolicy)/);
  });
});

describe("helpers", () => {
  it("explains reason codes in plain words", () => {
    expect(reasonText("allows:s3:*")).toContain("more than read-only");
    expect(reasonText("can:iam:CreateUser")).toContain("iam:CreateUser");
    expect(reasonText("cost:throttled")).toContain("Cost checks");
    expect(reasonText("cannot_assume")).toContain("external id");
    expect(reasonText("zzz")).toContain("could not be completed");
  });
  it("formats money and parses regions", () => {
    expect(dollars(800)).toBe("$8.00");
    expect(dollars(null)).toBe("");
    expect(parseRegions("ap-south-1, us-east-1")).toEqual(["ap-south-1", "us-east-1"]);
    expect(parseRegions("EU")).toBeNull();
    expect(parseRegions("us-east-1; ls")).toBeNull();
    expect(parseRegions("a-b-1 a-b-2 a-b-3 a-b-4 a-b-5 a-b-6 a-b-7")).toBeNull();
    expect(parseRegions("")).toEqual([]);
  });
  it("drops unknown filters", () => {
    expect(cleanCloudFilters({ category: "cost", severity: "high", page: "2" })).toEqual({ provider: "", category: "cost", severity: "high", page: 2 });
    expect(cleanCloudFilters({ category: "x", severity: ["low"], page: "0" })).toEqual({ provider: "", category: "", severity: "low", page: 1 });
    expect(cleanCloudFilters({ provider: "azure" }).provider).toBe("azure");
    expect(cleanCloudFilters({ provider: "oracle" }).provider).toBe("");
  });
});

import { AWS_REGIONS, MAX_REGIONS, regionsFromForm } from "./watchdog";

describe("region checklist", () => {
  it("offers real, unique region names and marks our two defaults", () => {
    const codes = AWS_REGIONS.map((r) => r.code);
    expect(new Set(codes).size).toBe(codes.length);
    expect(codes.every((c) => /^[a-z]{2}-[a-z]+-\d$/.test(c))).toBe(true);
    expect(AWS_REGIONS.filter((r) => r.default).map((r) => r.code).sort()).toEqual(["ap-south-1", "us-east-1"]);
  });
  it("accepts up to six ticked regions, removes duplicates, refuses anything else", () => {
    expect(regionsFromForm(["ap-south-1", "us-east-1", "ap-south-1"])).toEqual(["ap-south-1", "us-east-1"]);
    expect(regionsFromForm([])).toEqual([]);
    expect(regionsFromForm(["ap-south-1", "us-east-1", "us-east-2", "eu-west-1", "eu-west-2", "ca-central-1"])).toHaveLength(MAX_REGIONS);
    expect(regionsFromForm(["ap-south-1", "us-east-1", "us-east-2", "eu-west-1", "eu-west-2", "ca-central-1", "eu-north-1"])).toBeNull();
    expect(regionsFromForm(["EU!!"])).toBeNull();
    expect(regionsFromForm(["us-east-1; ls"])).toBeNull();
  });
});
