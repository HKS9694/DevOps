import { attachGuard } from "./guard";
import type { Policy } from "./policy";
import type { ReportEvent } from "./reporter";
import { ask, notify } from "./ui";

chrome.runtime.sendMessage({ type: "policy", host: location.hostname }, (res: { policy: Policy; site: string | null } | undefined) => {
  if (!res?.policy?.enabled || !res.site) return;      // not enrolled, notice not confirmed, or not a listed site: do nothing at all
  const site = res.site;
  attachGuard(document, {
    policy: res.policy, site, ask, notify,
    report: (events: ReportEvent[]) => { void chrome.runtime.sendMessage({ type: "report", events }); },
  });
});
