// Detection runs only in the browser, on text the employee is about to send. Nothing here stores or returns the text:
// a hit is a rule id and the character ranges to mask.
import type { Policy } from "./policy";

export type Hit = { rule: string; ranges: Array<[number, number]> };

const D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

export function verhoeff(digits: string): boolean {
  let c = 0;
  const rev = digits.split("").reverse();
  for (let i = 0; i < rev.length; i++) c = D[c]![P[i % 8]![Number(rev[i])]!]!;
  return c === 0;
}

export function luhn(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (dbl) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function scan(text: string, re: RegExp, ok: (m: RegExpExecArray) => boolean): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  for (const m of text.matchAll(new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g"))) {
    if (ok(m as RegExpExecArray)) out.push([m.index!, m.index! + m[0].length]);
  }
  return out;
}

const digitsOf = (s: string) => s.replace(/[ -]/g, "");
const SECRETS = [
  /\bAKIA[0-9A-Z]{16}\b/, /\bgh[pousr]_[A-Za-z0-9]{30,}\b/, /\bgithub_pat_[A-Za-z0-9_]{40,}\b/, /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/, /\b[sr]k_live_[A-Za-z0-9]{16,}\b/, /\bAIza[0-9A-Za-z_-]{35}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
];

export function detect(text: string, policy: Pick<Policy, "rules" | "keywords" | "bulk_email_threshold">): Hit[] {
  const hits: Hit[] = [];
  const on = (rule: string) => (policy.rules[rule] ?? "warn") !== "allow";
  if (on("pan")) {
    const r = scan(text, /\b[A-Z]{5}[0-9]{4}[A-Z]\b/, (m) => "ABCFGHLJPT".includes(m[0][3]!));
    if (r.length) hits.push({ rule: "pan", ranges: r });
  }
  if (on("aadhaar")) {
    const r = scan(text, /(?<![\d-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d-])/, (m) => verhoeff(digitsOf(m[0])));
    if (r.length) hits.push({ rule: "aadhaar", ranges: r });
  }
  if (on("card")) {
    const r = scan(text, /(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])/, (m) => {
      const d = digitsOf(m[0]);
      return d.length >= 13 && d.length <= 19 && luhn(d);
    });
    if (r.length) hits.push({ rule: "card", ranges: r });
  }
  if (on("api_key")) {
    const r = SECRETS.flatMap((re) => scan(text, re, () => true));
    if (r.length) hits.push({ rule: "api_key", ranges: r.sort((a, b) => a[0] - b[0]) });
  }
  if (on("bulk_email")) {
    const r = scan(text, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, () => true);
    if (r.length >= policy.bulk_email_threshold) hits.push({ rule: "bulk_email", ranges: r });
  }
  if (on("keyword") && policy.keywords.length) {
    const lower = text.toLowerCase();
    const r: Array<[number, number]> = [];
    for (const k of policy.keywords) {
      const w = k.toLowerCase();
      if (!w) continue;
      for (let i = lower.indexOf(w); i !== -1; i = lower.indexOf(w, i + w.length)) r.push([i, i + w.length]);
    }
    if (r.length) hits.push({ rule: "keyword", ranges: r.sort((a, b) => a[0] - b[0]) });
  }
  return hits;
}
