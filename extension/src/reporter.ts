// The ONLY thing that leaves the browser. An event cannot carry text: its type has four fields and the sender
// copies exactly those four, whatever object it is handed.
import { ACTIONS_EVENT, RULES, SITES, SITE_USE, type EventAction } from "./catalog";

export type ReportEvent = { site: string; rule: string; action: EventAction | "seen"; count: number };

export function ruleEvent(site: string, rule: string, action: EventAction, ranges: number): ReportEvent {
  if (!(site in SITES) || !(rule in RULES) || !(ACTIONS_EVENT as readonly string[]).includes(action)) throw new Error("not reportable");
  return { site, rule, action, count: Math.min(100, Math.max(1, Math.floor(ranges))) };
}

export const usageEvent = (site: string): ReportEvent => ({ site, rule: SITE_USE, action: "seen", count: 1 });

export function payload(userEmail: string | null, events: ReportEvent[]): string {
  return JSON.stringify({
    user_email: userEmail,
    events: events.slice(0, 100).map((e) => ({ site: e.site, rule: e.rule, action: e.action, count: e.count })),
  });
}

export async function send(fetcher: typeof fetch, base: string, token: string, userEmail: string | null, events: ReportEvent[]): Promise<boolean> {
  if (!events.length) return true;
  try {
    const r = await fetcher(`${base}/extension/events`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Extension-Token": token }, body: payload(userEmail, events),
    });
    return r.ok;
  } catch {
    return false;
  }
}
