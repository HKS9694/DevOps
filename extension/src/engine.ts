import { type ConfigAction } from "./catalog";
import { detect, type Hit } from "./detectors";
import type { Policy } from "./policy";

const STRENGTH: Record<ConfigAction, number> = { allow: 0, warn: 1, mask: 2, block: 3 };

export type Decision = { action: ConfigAction; hits: Hit[] };

export function decide(text: string, policy: Policy): Decision {
  const hits = detect(text, policy);
  let action: ConfigAction = "allow";
  for (const h of hits) {
    const a = policy.rules[h.rule] ?? "warn";
    if (STRENGTH[a] > STRENGTH[action]) action = a;
  }
  return { action, hits };
}

/** Replaces every detected range with a placeholder. The placeholder names the rule, never any part of the value. */
export function mask(text: string, hits: Hit[]): string {
  const all = hits.flatMap((h) => h.ranges.map(([s, e]) => ({ s, e, rule: h.rule }))).sort((a, b) => a.s - b.s || b.e - a.e);
  let out = "";
  let pos = 0;
  for (const r of all) {
    if (r.s < pos) continue;                       // overlaps a range already masked
    out += text.slice(pos, r.s) + `[REDACTED ${r.rule}]`;
    pos = r.e;
  }
  return out + text.slice(pos);
}
