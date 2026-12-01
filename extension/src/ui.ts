// Small in-page notices built with DOM calls only (no innerHTML), so nothing typed or detected can become markup.
const ID = "shadow-ai-guard-ui";

function box(doc: Document, text: string): HTMLDivElement {
  doc.getElementById(ID)?.remove();
  const d = doc.createElement("div");
  d.id = ID;
  d.setAttribute("role", "alertdialog");
  d.setAttribute("aria-label", "Company AI-use notice");
  d.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;max-width:360px;padding:14px;border-radius:8px;" +
    "background:#111;color:#fff;font:14px/1.4 system-ui,sans-serif;box-shadow:0 4px 20px rgba(0,0,0,.4)";
  const p = doc.createElement("p");
  p.style.margin = "0 0 8px";
  p.textContent = text;
  d.append(p);
  doc.body.append(d);
  return d;
}

export function notify(doc: Document, text: string): void {
  const d = box(doc, text);
  const b = doc.createElement("button");
  b.textContent = "OK";
  b.style.cssText = "padding:4px 12px;cursor:pointer";
  b.addEventListener("click", () => d.remove());
  d.append(b);
  b.focus();
}

export function ask(doc: Document, text: string): Promise<boolean> {
  return new Promise((resolve) => {
    const d = box(doc, text);
    const done = (v: boolean) => { d.remove(); resolve(v); };
    for (const [label, v] of [["Cancel", false], ["Send anyway", true]] as const) {
      const b = doc.createElement("button");
      b.textContent = label;
      b.style.cssText = "padding:4px 12px;margin-right:8px;cursor:pointer";
      b.addEventListener("click", () => done(v));
      d.append(b);
      if (!v) b.focus();
    }
  });
}
