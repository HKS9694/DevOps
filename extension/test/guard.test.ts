// @vitest-environment jsdom
import { beforeEach, describe, expect, it } from "vitest";
import { attachGuard, type Deps } from "../src/guard";
import type { Policy } from "../src/policy";
import type { ReportEvent } from "../src/reporter";

const PAN = "ABCPE1234F";
const policy = (rules: Policy["rules"]): Policy => ({ enabled: true, poll_seconds: 900, sites: [], rules, keywords: [], bulk_email_threshold: 5 });

let reported: ReportEvent[];
let notices: string[];
let answer: boolean;
let asked: number;
let detachPrev: (() => void) | null = null;

function setup(rules: Policy["rules"]) {
  detachPrev?.();
  document.body.innerHTML = '<textarea id="box"></textarea><button type="submit" id="go">Send</button>';
  reported = []; notices = []; asked = 0; answer = true;
  const deps: Deps = {
    policy: policy(rules), site: "chatgpt",
    report: (e) => reported.push(...e),
    ask: async () => { asked++; return answer; },
    notify: (_d, t) => notices.push(t),
  };
  const detach = attachGuard(document, deps);
  detachPrev = detach;
  const box = document.getElementById("box") as HTMLTextAreaElement;
  let sent = 0;
  document.getElementById("go")!.addEventListener("click", () => { sent++; });
  box.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") sent++; });
  return { box, go: document.getElementById("go")!, sent: () => sent, detach };
}
const enter = (el: Element) => el.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
const tick = () => new Promise((r) => setTimeout(r, 5));

describe("guard", () => {
  beforeEach(() => { document.body.innerHTML = ""; });

  it("lets clean messages through without reporting anything", async () => {
    const s = setup({ pan: "block" });
    s.box.value = "hello team";
    enter(s.box);
    s.go.click();
    await tick();
    expect(s.sent()).toBe(2);
    expect(reported).toEqual([]);
  });

  it("blocks: the message is not sent and only site/rule/action/count are reported", async () => {
    const s = setup({ pan: "block" });
    s.box.value = `pan ${PAN}`;
    enter(s.box);
    s.go.click();
    await tick();
    expect(s.sent()).toBe(0);
    expect(reported).toEqual([{ site: "chatgpt", rule: "pan", action: "blocked", count: 1 }, { site: "chatgpt", rule: "pan", action: "blocked", count: 1 }]);
    expect(JSON.stringify(reported)).not.toContain(PAN);
    expect(notices[0]).toContain("Indian PAN number");
    expect(notices[0]).not.toContain(PAN);
  });

  it("masks: the box is rewritten and nothing is sent until the user sends again", async () => {
    const s = setup({ pan: "mask" });
    s.box.value = `pan ${PAN}`;
    s.go.click();
    await tick();
    expect(s.box.value).toBe("pan [REDACTED pan]");
    expect(s.sent()).toBe(0);
    expect(reported).toEqual([{ site: "chatgpt", rule: "pan", action: "masked", count: 1 }]);
  });

  it("warns: cancel keeps the message, send anyway lets it through once", async () => {
    const s = setup({ pan: "warn" });
    s.box.value = `pan ${PAN}`;
    answer = false;
    s.go.click();
    await tick();
    expect(s.sent()).toBe(0);
    expect(reported.map((e) => e.action)).toEqual(["cancelled"]);
    reported.length = 0;
    answer = true;
    s.go.click();
    await tick();
    expect(s.sent()).toBe(1);
    expect(reported.map((e) => e.action)).toEqual(["proceeded"]);
    expect(asked).toBe(2);
  });

  it("ignores Shift+Enter and typing in non-message fields", async () => {
    const s = setup({ pan: "block" });
    s.box.value = PAN;
    s.box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", shiftKey: true, bubbles: true, cancelable: true }));
    const other = document.createElement("input");
    document.body.append(other);
    other.value = PAN;
    enter(other);
    await tick();
    expect(reported).toEqual([]);
  });

  it("does nothing after it is detached", async () => {
    const s = setup({ pan: "block" });
    s.detach();
    s.box.value = PAN;
    s.go.click();
    await tick();
    expect(s.sent()).toBe(1);
    expect(reported).toEqual([]);
  });
});
