import type { Metadata } from "next";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { type ScheduleList, type ScheduleRun } from "@/lib/schedule";
import { type AzureConnection } from "@/lib/azure";
import { type CostView } from "@/lib/cost";
import { cleanCloudFilters, type Connection, type Finding, type Scan, type Summary } from "@/lib/watchdog";
import { CostTab } from "./cost-tab";
import { FindingsTab } from "./findings-tab";
import { NOTICES } from "./notices";
import { SetupTab } from "./setup-tab";
import { CloudTabs, type CloudTab } from "./tabs";

export const metadata: Metadata = { title: { absolute: "Cloud Watchdog · EsySecure Watch" } };
const PAGE = 20;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

export default async function CloudPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCloud) return <NoPermission what="Cloud Watchdog is available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[one(sp.notice) ?? ""];
  const f = cleanCloudFilters(sp);

  let conn: Connection;
  try {
    conn = (await api<Connection>("/security/aws", { returnTo: "/cloud" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="Cloud Watchdog is not switched on for your company. Ask your IT provider to enable it." />;
    throw e;
  }
  let azure: AzureConnection = { connected: false };
  try {
    azure = (await api<AzureConnection>("/security/cloud/azure", { returnTo: "/cloud" })).data;
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
  }
  const azureSet = azure.status !== undefined;
  const hasConnection = !!conn.status || azureSet;
  const anyConnected = conn.status === "connected" || (azureSet && azure.status === "connected");
  // Findings once something is connected, Setup until then. The tab can also be chosen in the address.
  const asked = one(sp.tab);
  const tab: CloudTab = asked === "setup" || asked === "findings" || asked === "cost" ? asked : hasConnection ? "findings" : "setup";
  const cloud: "aws" | "azure" = one(sp.cloud) === "azure" ? "azure" : "aws";

  let summary: Summary | null = null, scans: Scan[] = [], findings: Finding[] = [], total = 0;
  if (hasConnection) {
    summary = (await api<Summary>("/security/aws/summary", { returnTo: "/cloud" })).data;
    if (tab === "findings") {
      scans = (await api<Scan[]>("/security/aws/scans", { returnTo: "/cloud" })).data;
      const res = await api<Finding[]>("/security/aws/findings", { returnTo: "/cloud", query: { provider: f.provider || undefined, category: f.category, severity: f.severity, limit: PAGE, offset: (f.page - 1) * PAGE } });
      findings = res.data;
      total = Number(res.headers.get("X-Total-Count") ?? findings.length);
    }
  }
  const openCount = summary ? summary.open_security.high + summary.open_security.medium + summary.open_security.low + summary.open_cost : null;

  let costView: CostView | null = null;
  if (tab === "cost" && hasConnection) {
    try {
      costView = (await api<CostView>("/security/cloud/cost", { returnTo: "/cloud" })).data;
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
    }
  }

  let sched: ScheduleList | null = null, runs: ScheduleRun[] = [];
  if (tab === "setup") {
    try {
      sched = (await api<ScheduleList>("/security/cloud/schedules", { returnTo: "/cloud" })).data;
      runs = (await api<ScheduleRun[]>("/security/cloud/schedules-runs", { returnTo: "/cloud", query: { limit: 10 } })).data;
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
    }
  }

  const link = (page: number) => {
    const p = new URLSearchParams({ tab: "findings" });
    if (f.provider) p.set("provider", f.provider);
    if (f.category) p.set("category", f.category);
    if (f.severity) p.set("severity", f.severity);
    if (page > 1) p.set("page", String(page));
    return `/cloud?${p.toString()}`;
  };
  const lastPage = Math.max(1, Math.ceil(total / PAGE));

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Cloud Watchdog</h1>
      <p className="mt-1 max-w-3xl text-slate-800">
        Looks at the configuration and costs of your AWS account and your Azure subscriptions through read-only access and explains problems in plain language, with steps to fix them.
        It never changes anything in your accounts. Results are advisory, from automated checks, and are not a guarantee or a certification.
      </p>
      <CloudTabs tab={tab} openCount={openCount} />
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 max-w-4xl rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}
      {tab === "cost" ? <CostTab view={costView} hasConnection={hasConnection} anyConnected={anyConnected} />
        : tab === "findings"
        ? <FindingsTab summary={summary} scans={scans} findings={findings} total={total} f={f} lastPage={lastPage} link={link} anyConnected={anyConnected} hasConnection={hasConnection} />
        : <SetupTab conn={conn} azure={azure} cloud={cloud} cloudAsked={one(sp.cloud) !== undefined} sched={sched} runs={runs} anyConnected={anyConnected} notice={one(sp.notice) ?? ""} openParam={one(sp.open) ?? ""} />}
    </section>
  );
}
