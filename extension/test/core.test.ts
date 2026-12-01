import { describe, expect, it } from "vitest";
import { detect, luhn, verhoeff } from "../src/detectors";
import { decide, mask } from "../src/engine";
import { INERT, parsePolicy, siteForHost, type Policy } from "../src/policy";
import { payload, ruleEvent, send, usageEvent } from "../src/reporter";

const base: Policy = { enabled: true, poll_seconds: 900, sites: [{ id: "chatgpt", name: "ChatGPT", hosts: ["chatgpt.com"] }],
  rules: {}, keywords: [], bulk_email_threshold: 5 };
const with_ = (o: Partial<Policy>): Policy => ({ ...base, ...o });

function aadhaar(): string {                       // build a Verhoeff-valid number so the test needs no real one
  for (let i = 0; i < 10; i++) { const n = "23456789012".slice(0, 11) + i; if (verhoeff(n)) return n; }
  throw new Error("none");
}

describe("detectors", () => {
  it("finds a PAN only with a valid holder-type letter", () => {
    expect(detect("my pan ABCPE1234F ok", base).map((h) => h.rule)).toEqual(["pan"]);
    expect(detect("code ABCZE1234F", base)).toEqual([]);
    expect(detect("xABCPE1234F", base)).toEqual([]);
  });
  it("checks Aadhaar with Verhoeff, with or without spaces", () => {
    const a = aadhaar();
    expect(detect(`id ${a}`, base).map((h) => h.rule)).toEqual(["aadhaar"]);
    const spaced = `${a.slice(0, 4)} ${a.slice(4, 8)} ${a.slice(8)}`;
    expect(detect(spaced, base).map((h) => h.rule)).toEqual(["aadhaar"]);
    const bad = a.slice(0, 11) + ((Number(a[11]) + 1) % 10);
    expect(detect(bad, base).filter((h) => h.rule === "aadhaar")).toEqual([]);
  });
  it("checks cards with Luhn", () => {
    expect(luhn("4111111111111111")).toBe(true);
    expect(detect("card 4111 1111 1111 1111", base).map((h) => h.rule)).toEqual(["card"]);
    expect(detect("card 4111 1111 1111 1112", base)).toEqual([]);
    expect(detect("order 1234567890123", base)).toEqual([]);
  });
  it("finds common API keys and private keys", () => {
    const keys = ["AKIAABCDEFGHIJKLMNOP", "ghp_" + "a".repeat(36), "xoxb-1234567890-abcdefghij", "sk-" + "A1".repeat(15), "-----BEGIN RSA PRIVATE KEY-----"];
    for (const k of keys) expect(detect(`token ${k} end`, base).map((h) => h.rule)).toContain("api_key");
    expect(detect("the skill-based approach", base)).toEqual([]);
  });
  it("flags many emails only at the threshold", () => {
    const emails = (n: number) => Array.from({ length: n }, (_, i) => `p${i}@x.com`).join(", ");
    expect(detect(emails(4), base)).toEqual([]);
    expect(detect(emails(5), base).map((h) => h.rule)).toEqual(["bulk_email"]);
    expect(detect(emails(3), with_({ bulk_email_threshold: 3 })).map((h) => h.rule)).toEqual(["bulk_email"]);
  });
  it("matches company keywords case-insensitively", () => {
    const p = with_({ keywords: ["Project Falcon"] });
    expect(detect("about project FALCON launch", p)[0]?.ranges).toEqual([[6, 20]]);
    expect(detect("nothing here", p)).toEqual([]);
  });
  it("skips a rule set to allow", () => {
    expect(detect("ABCPE1234F", with_({ rules: { pan: "allow" } }))).toEqual([]);
  });
});

describe("engine", () => {
  it("takes the strongest action among hits", () => {
    const p = with_({ rules: { pan: "warn", api_key: "block" } });
    expect(decide("ABCPE1234F", p).action).toBe("warn");
    expect(decide("ABCPE1234F and AKIAABCDEFGHIJKLMNOP", p).action).toBe("block");
    expect(decide("hello", p).action).toBe("allow");
  });
  it("masks with a placeholder that holds none of the value", () => {
    const text = "pan ABCPE1234F and key AKIAABCDEFGHIJKLMNOP.";
    const out = mask(text, decide(text, base).hits);
    expect(out).toBe("pan [REDACTED pan] and key [REDACTED api_key].");
    expect(out).not.toContain("ABCPE");
  });
});

describe("policy", () => {
  it("is inert unless the server says enabled", () => {
    expect(parsePolicy(null)).toEqual(INERT);
    expect(parsePolicy({ enabled: false, poll_seconds: 300 }).enabled).toBe(false);
    expect(parsePolicy({ enabled: "yes" }).enabled).toBe(false);
  });
  it("takes hosts from its own list and ignores unknown rules and actions", () => {
    const p = parsePolicy({ enabled: true, sites: [{ id: "chatgpt", hosts: ["evil.example"] }, { id: "nope" }],
      rules: { pan: "block", pan2: "block", card: "delete" }, keywords: ["ok word", "x", 5], bulk_email_threshold: 1000 });
    expect(p.sites).toEqual([{ id: "chatgpt", name: "ChatGPT", hosts: ["chatgpt.com", "chat.openai.com"] }]);
    expect(p.rules).toEqual({ pan: "block" });
    expect(p.keywords).toEqual(["ok word"]);
    expect(p.bulk_email_threshold).toBe(100);
  });
  it("matches only listed hosts exactly", () => {
    const p = parsePolicy({ enabled: true, sites: [{ id: "claude" }] });
    expect(siteForHost(p, "claude.ai")).toBe("claude");
    expect(siteForHost(p, "claude.ai.evil.com")).toBeNull();
    expect(siteForHost(p, "chatgpt.com")).toBeNull();
    expect(siteForHost(INERT, "claude.ai")).toBeNull();
  });
});

describe("reporter: nothing but site, rule, action and count leaves the browser", () => {
  it("builds events without any text", () => {
    const secret = "AKIAABCDEFGHIJKLMNOP and ABCPE1234F and Project Falcon";
    const p = with_({ keywords: ["Project Falcon"] });
    const events = decide(secret, p).hits.map((h) => ruleEvent("chatgpt", h.rule, "blocked", h.ranges.length));
    const body = payload("emp@x.com", [...events, usageEvent("chatgpt")]);
    for (const piece of ["AKIA", "ABCPE", "Falcon", "and"]) expect(body).not.toContain(piece);
    const parsed = JSON.parse(body);
    expect(Object.keys(parsed).sort()).toEqual(["events", "user_email"]);
    for (const e of parsed.events) expect(Object.keys(e).sort()).toEqual(["action", "count", "rule", "site"]);
  });
  it("copies only the four fields even from a polluted object", () => {
    const dirty = { site: "chatgpt", rule: "pan", action: "blocked", count: 1, text: "SECRET-PROMPT" } as never;
    expect(payload(null, [dirty])).not.toContain("SECRET-PROMPT");
  });
  it("refuses unknown values and caps counts", () => {
    expect(() => ruleEvent("evil", "pan", "blocked", 1)).toThrow();
    expect(() => ruleEvent("chatgpt", "free_text", "blocked", 1)).toThrow();
    expect(ruleEvent("chatgpt", "pan", "warned", 5000).count).toBe(100);
  });
  it("sends with the token header and reports failure instead of throwing", async () => {
    let seen: { url: string; init: RequestInit } | undefined;
    const ok = (async (url: string, init: RequestInit) => { seen = { url, init }; return { ok: true }; }) as unknown as typeof fetch;
    expect(await send(ok, "https://api.example", "ext_x", null, [usageEvent("claude")])).toBe(true);
    expect(seen?.url).toBe("https://api.example/extension/events");
    expect((seen?.init.headers as Record<string, string>)["X-Extension-Token"]).toBe("ext_x");
    const down = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    expect(await send(down, "https://api.example", "ext_x", null, [usageEvent("claude")])).toBe(false);
  });
});
