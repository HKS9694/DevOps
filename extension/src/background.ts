// The service worker holds the enrolment token and talks to the company's Shadow AI Guard API. Page scripts never see the token.
import { parsePolicy, siteForHost, INERT, type Policy } from "./policy";
import { send, usageEvent, type ReportEvent } from "./reporter";

declare const __API_ORIGIN__: string;

async function managed(): Promise<{ token?: string; user_email?: string }> {
  try { return (await chrome.storage.managed.get(["token", "user_email"])) as { token?: string; user_email?: string }; } catch { return {}; }
}

async function refresh(): Promise<Policy> {
  const { token } = await managed();
  if (!token) { await chrome.storage.local.set({ policy: INERT }); return INERT; }
  try {
    const r = await fetch(`${__API_ORIGIN__}/extension/policy`, { headers: { "X-Extension-Token": token } });
    const policy = r.ok ? parsePolicy(await r.json()) : INERT;       // a revoked token or an error leaves the extension inert
    await chrome.storage.local.set({ policy, checked_at: Date.now() });
    return policy;
  } catch {
    return ((await chrome.storage.local.get("policy")).policy as Policy | undefined) ?? INERT;   // offline: keep the last policy
  }
}

async function report(events: ReportEvent[]): Promise<void> {
  const { token, user_email } = await managed();
  if (!token) return;
  const queued = ((await chrome.storage.local.get("queue")).queue as ReportEvent[] | undefined) ?? [];
  const all = [...queued, ...events].slice(-200);
  const ok = await send(fetch, __API_ORIGIN__, token, user_email ?? null, all.slice(0, 100));
  await chrome.storage.local.set({ queue: ok ? all.slice(100) : all });
}

async function usageOnce(site: string): Promise<void> {
  const day = new Date().toISOString().slice(0, 10);
  const key = `seen_${site}`;
  if ((await chrome.storage.local.get(key))[key] === day) return;
  await chrome.storage.local.set({ [key]: day });
  await report([usageEvent(site)]);
}

chrome.runtime.onMessage.addListener((msg: { type: string; host?: string; events?: ReportEvent[] }, _sender, reply) => {
  (async () => {
    const policy = ((await chrome.storage.local.get("policy")).policy as Policy | undefined) ?? (await refresh());
    if (msg.type === "policy") {
      const site = msg.host ? siteForHost(policy, msg.host) : null;
      if (site) void usageOnce(site);
      reply({ policy, site });
    } else if (msg.type === "report" && policy.enabled) {
      await report(msg.events ?? []);
      reply({ ok: true });
    } else if (msg.type === "status") {
      const { checked_at } = await chrome.storage.local.get("checked_at");
      reply({ enabled: policy.enabled, notice_version: policy.notice_version ?? null, checked_at: checked_at ?? null, sites: policy.sites.map((s) => s.name) });
    } else reply({});
  })();
  return true;
});

chrome.runtime.onInstalled.addListener(() => { void chrome.alarms.create("refresh", { periodInMinutes: 15 }); void refresh(); });
chrome.runtime.onStartup.addListener(() => { void refresh(); });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === "refresh") void refresh(); });
