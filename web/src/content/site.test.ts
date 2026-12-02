import { describe, expect, it } from "vitest";
import { allCopy, ESYIT, ROADMAP, SECURE, SECURE_MODULES, SERVICES } from "./site";

describe("website copy", () => {
  it("makes no guarantee, certification or compliance promise", () => {
    const banned = /(100\s?%|guarantee[sd]?\b|\bcertified\b|\bcertification\b|\bcompliant\b|fully secure|unhackable|bulletproof)/gi;
    for (const text of allCopy()) {
      for (const sentence of text.split(/(?<=[.!?])\s+/)) {
        for (const m of sentence.matchAll(banned)) {
          // such a word may appear only to deny a promise: "not a guarantee", "does not guarantee", "not legal advice and not a certification"
          const before = sentence.slice(0, m.index);
          expect(before, sentence).toMatch(/\b(not|no|never|cannot|nor)\b/i);
        }
      }
    }
  });
  it("avoids stock marketing phrases and long dashes, which make copy read as generated", () => {
    const stock = /(seamless|empower|robust|leverage|unlock|streamline|revolution|cutting-edge|game-chang|in today's|journey|holistic|made simple|next-level|best-in-class|world-class|state-of-the-art|supercharge|elevate|effortless|at the click of|take (it|your \w+) to the next|peace of mind|one-stop|all-in-one|end-to-end)/i;
    for (const t of allCopy()) {
      expect(t, t).not.toMatch(stock);
      expect(t, t).not.toMatch(/[\u2013\u2014]/);
    }
  });
  it("catches a real promise (the check itself works)", () => {
    const promise = "Your data is fully secure and we guarantee it.";
    const hit = [...promise.matchAll(/(guarantee[sd]?\b|fully secure)/gi)];
    expect(hit.length).toBe(2);
    expect(promise.slice(0, hit[0]!.index)).not.toMatch(/\b(not|no|never|cannot|nor)\b/i);
  });
  it("says what each product cannot do", () => {
    expect(ESYIT.limits.length).toBeGreaterThan(1);
    expect(SECURE.limits.join(" ")).toMatch(/advisory/i);
    for (const m of SECURE_MODULES) expect(m.limits.length, m.id).toBeGreaterThan(20);
  });
  it("has the seven modules, each with a how-to", () => {
    expect(SECURE_MODULES.map((m) => m.id)).toEqual(["leaks", "cloud", "readiness", "shadow-ai", "keys", "backups", "agents"]);
    for (const m of SECURE_MODULES) expect(m.how.length, m.id).toBe(3);
  });
  it("names no company size or size limit", () => {
    for (const t of allCopy()) expect(t, t).not.toMatch(/10 to 200|small and mid|mid-sized|\b200 (people|employees)|growing compan|no IT department/i);
  });
  it("labels every planned feature as not available yet, and never as available", () => {
    expect(ROADMAP.length).toBeGreaterThan(0);
    for (const r of ROADMAP) expect(r.text, r.title).toMatch(/Planned, not available yet\./);
  });
  it("lists the upcoming security work as planned and never as available", () => {
    const secure = ROADMAP.filter((r) => r.product === "secure").map((r) => r.title);
    expect(secure).toEqual(["Google Cloud", "Microsoft 365 and Google Workspace settings", "Kubernetes", "Servers inside your own network"]);
    for (const r of ROADMAP) expect(r.text.startsWith("Planned, not available yet."), r.title).toBe(true);
  });
  it("keeps support and projects as the two services", () => {
    expect(SERVICES.map((s) => s.id)).toEqual(["support", "projects"]);
  });
});
