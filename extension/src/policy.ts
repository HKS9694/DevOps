import { ACTIONS_CONFIG, RULES, SITES, type ConfigAction } from "./catalog";

export type Policy = {
  enabled: boolean;
  poll_seconds: number;
  notice_version?: string;
  sites: Array<{ id: string; name: string; hosts: string[] }>;
  rules: Record<string, ConfigAction>;
  keywords: string[];
  bulk_email_threshold: number;
};

export const INERT: Policy = { enabled: false, poll_seconds: 900, sites: [], rules: {}, keywords: [], bulk_email_threshold: 5 };

/** Accepts only what we understand. Anything odd makes the extension inert rather than guessing. */
export function parsePolicy(raw: unknown): Policy {
  if (typeof raw !== "object" || raw === null) return INERT;
  const r = raw as Record<string, unknown>;
  const poll = typeof r.poll_seconds === "number" && r.poll_seconds >= 60 && r.poll_seconds <= 86400 ? r.poll_seconds : 900;
  if (r.enabled !== true) return { ...INERT, poll_seconds: poll };
  const sites = (Array.isArray(r.sites) ? r.sites : []).flatMap((s) => {
    const id = (s as { id?: unknown })?.id;
    return typeof id === "string" && id in SITES ? [{ id, name: SITES[id]!.name, hosts: SITES[id]!.hosts }] : [];   // hosts come from OUR list, never the server's
  });
  const rules: Record<string, ConfigAction> = {};
  for (const [k, v] of Object.entries((r.rules as Record<string, unknown>) ?? {})) {
    if (k in RULES && (ACTIONS_CONFIG as readonly unknown[]).includes(v)) rules[k] = v as ConfigAction;
  }
  const keywords = (Array.isArray(r.keywords) ? r.keywords : []).filter((k): k is string => typeof k === "string" && k.length >= 2 && k.length <= 64).slice(0, 50);
  const t = typeof r.bulk_email_threshold === "number" ? Math.round(r.bulk_email_threshold) : 5;
  return { enabled: true, poll_seconds: poll, notice_version: typeof r.notice_version === "string" ? r.notice_version : undefined,
    sites, rules, keywords, bulk_email_threshold: Math.min(100, Math.max(2, t)) };
}

export function siteForHost(policy: Policy, host: string): string | null {
  if (!policy.enabled) return null;
  const h = host.toLowerCase();
  return policy.sites.find((s) => s.hosts.includes(h))?.id ?? null;
}
