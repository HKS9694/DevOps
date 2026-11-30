import type { Metadata } from "next";
import { NoPermission } from "@/components/no-permission";
import { RotateKey } from "@/components/rotate-key";
import { api, ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

export const metadata: Metadata = { title: "Settings" };

type Settings = { tenant: { id: number; name: string }; integrations: { provider: string; connected: boolean }[]; slack_connected: boolean; ai_enabled: boolean; can_rotate_key: boolean };
const PROVIDER: Record<string, string> = { m365: "Microsoft 365", google: "Google Workspace" };

export default async function SettingsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me, tenantId } = await getContext();
  const rights = uiRights(me);
  if (!rights.canSeeSettings) return <NoPermission what="Settings are available to company administrators and IT staff." />;
  const reauth = (await searchParams).notice === "reauth";
  let s: Settings;
  try {
    s = (await api<Settings>("/tenant/settings", { tenantId, returnTo: "/settings" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="You do not have access to these settings." />;
    throw e;
  }
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Settings</h1>
      <p className="mt-1 text-slate-800">{s.tenant.name}</p>

      <h2 className="mt-6 text-lg font-semibold">Connected services</h2>
      <ul className="mt-2 max-w-xl divide-y divide-slate-200 rounded border border-slate-300 bg-white">
        <li className="flex justify-between gap-4 px-4 py-3">
          <span>Identity provider</span>
          <span className="font-medium">{s.integrations.length === 0 ? "Not connected" : s.integrations.map((i) => PROVIDER[i.provider] ?? i.provider).join(", ")}</span>
        </li>
        <li className="flex justify-between gap-4 px-4 py-3">
          <span>Slack</span>
          <span className="font-medium">{s.slack_connected ? "Connected" : "Not connected"}</span>
        </li>
        <li className="flex justify-between gap-4 px-4 py-3">
          <span>AI assistance</span>
          <span className="font-medium">{s.ai_enabled ? "On" : "Off"}</span>
        </li>
      </ul>
      <p className="mt-2 max-w-xl text-sm text-slate-800">Connections and AI assistance are set up by your IT provider. When AI assistance is on, ticket text with passwords, keys and personal identifiers removed is sent to an AI service to help classify tickets and review quality.</p>

      <h2 className="mt-8 text-lg font-semibold">API key</h2>
      {reauth && <p role="status" className="mt-2 max-w-xl rounded border border-slate-300 bg-white p-3">You signed in again to confirm it is you. You can rotate the key now.</p>}
      {s.can_rotate_key ? (
        <div className="mt-2 max-w-xl">
          <p className="mb-3">The API key lets your own tools and integrations talk to the helpdesk. If it may have been exposed, rotate it. For your security you may be asked to sign in again first.</p>
          <RotateKey />
        </div>
      ) : (
        <p className="mt-2 max-w-xl">Only company administrators can rotate the API key.</p>
      )}
    </section>
  );
}
