// Watches the message box on a listed AI site. Reads the text only in memory to run the rules, then forgets it.
import { RULES } from "./catalog";
import { decide, mask } from "./engine";
import type { Policy } from "./policy";
import { ruleEvent, type ReportEvent } from "./reporter";

export type Deps = {
  policy: Policy;
  site: string;
  report: (events: ReportEvent[]) => void;
  ask: (doc: Document, text: string) => Promise<boolean>;
  notify: (doc: Document, text: string) => void;
};

const EDITABLE = 'textarea, [contenteditable="true"], [contenteditable="plaintext-only"], div[role="textbox"]';
const SEND = 'button[type="submit"], button[data-testid*="send" i], button[aria-label*="send" i], button[aria-label*="submit" i]';

const isEditable = (el: Element | null): el is HTMLElement => !!el && el.matches(EDITABLE);

function read(el: HTMLElement): string {
  return el instanceof HTMLTextAreaElement ? el.value : (el.innerText ?? el.textContent ?? "");
}

function write(el: HTMLElement, text: string): void {
  if (el instanceof HTMLTextAreaElement) el.value = text;
  else el.textContent = text;
  el.dispatchEvent(new Event("input", { bubbles: true }));
}

export function attachGuard(doc: Document, deps: Deps): () => void {
  let bypass = false;

  async function handle(e: Event, el: HTMLElement, resubmit: () => void): Promise<void> {
    if (bypass) return;
    const text = read(el);
    const d = decide(text, deps.policy);
    if (!d.hits.length || d.action === "allow") return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const names = d.hits.map((h) => RULES[h.rule]?.label ?? h.rule).join(", ");
    const events = (action: "blocked" | "masked" | "proceeded" | "cancelled" | "warned") =>
      d.hits.map((h) => ruleEvent(deps.site, h.rule, action, h.ranges.length));
    if (d.action === "block") {
      deps.report(events("blocked"));
      deps.notify(doc, `Your company does not allow this message to be sent to an AI service (${names}). Remove it and try again.`);
    } else if (d.action === "mask") {
      write(el, mask(text, d.hits));
      deps.report(events("masked"));
      deps.notify(doc, `Sensitive parts were replaced (${names}). Check the message, then send it.`);
    } else {
      const go = await deps.ask(doc, `This message may contain: ${names}. Your company asks you to be careful with this kind of data in AI services.`);
      deps.report(events(go ? "proceeded" : "cancelled"));
      if (go) {
        bypass = true;
        try { resubmit(); } finally { setTimeout(() => { bypass = false; }, 0); }
      }
    }
  }

  const onKey = (e: KeyboardEvent) => {
    const el = e.target as Element | null;
    if (e.key !== "Enter" || e.shiftKey || e.isComposing || !isEditable(el)) return;
    void handle(e, el, () => el.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true })));
  };
  const onClick = (e: MouseEvent) => {
    const btn = (e.target as Element | null)?.closest?.(SEND) as HTMLElement | null;
    if (!btn) return;
    const el = doc.querySelector<HTMLElement>(EDITABLE);
    if (el) void handle(e, el, () => btn.click());
  };
  doc.addEventListener("keydown", onKey, true);
  doc.addEventListener("click", onClick, true);
  return () => { doc.removeEventListener("keydown", onKey, true); doc.removeEventListener("click", onClick, true); };
}
