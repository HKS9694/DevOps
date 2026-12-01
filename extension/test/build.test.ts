import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SITES } from "../src/catalog";

describe("built extension", () => {
  execFileSync("node", ["build.mjs"], { env: { ...process.env, SHADOW_AI_API_ORIGIN: "https://api.shadow.test" } });
  const m = JSON.parse(readFileSync("dist/manifest.json", "utf8"));

  it("runs only on the listed AI hosts and talks only to the company API", () => {
    const hosts = Object.values(SITES).flatMap((s) => s.hosts);
    expect(m.content_scripts[0].matches.sort()).toEqual([...new Set(hosts)].map((h) => `https://${h}/*`).sort());
    expect(m.host_permissions).toContain("https://api.shadow.test/*");
    expect(m.host_permissions.filter((p: string) => !p.includes("api.shadow.test") && !hosts.some((h) => p === `https://${h}/*`))).toEqual([]);
  });
  it("asks for the smallest permissions, with no page-wide or tab access", () => {
    expect(m.permissions.sort()).toEqual(["alarms", "storage"]);
    expect(JSON.stringify(m)).not.toMatch(/<all_urls>|"tabs"|webRequest|cookies|history|scripting|\*:\/\/\*\/\*/);
  });
  it("refuses an API origin that is not a plain https origin", () => {
    for (const bad of ["http://api.x.com", "https://api.x.com/path", "https://*.x.com"]) {
      expect(() => execFileSync("node", ["build.mjs"], { env: { ...process.env, SHADOW_AI_API_ORIGIN: bad }, stdio: "pipe" })).toThrow();
    }
    execFileSync("node", ["build.mjs"]);
  });
  it("bundles the API origin into the background worker only", () => {
    expect(readFileSync("dist/background.js", "utf8")).toContain("api.example.invalid");
    expect(readFileSync("dist/content.js", "utf8")).not.toContain("X-Extension-Token");
  });
});
