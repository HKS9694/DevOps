import type { Metadata } from "next";
import { ApiError } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { AppNav, CurrentPath } from "@/components/app-nav";
import { selectTenant } from "./actions";

// The signed-in dashboard is not for search engines. EsySecure Watch pages set their own absolute titles.
export const metadata: Metadata = { title: { default: "EsyIT Manage", template: "%s · EsyIT Manage" }, robots: { index: false, follow: false } };

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  let ctx: Awaited<ReturnType<typeof getContext>>;
  try {
    ctx = await getContext();
  } catch (e) {
    // Signed in at the IdP, but the backend does not know (or will not accept) this account.
    if (e instanceof ApiError && e.status === 403) return <NoAccess />;
    throw e;
  }
  const { me, tenantId } = ctx;
  const rights = uiRights(me);
  const hasSecurity = rights.canSeeOverview || rights.canSeeSecurity || rights.canSeeCloud || rights.canSeeCompliance || rights.canSeeShadowAi || rights.canSeeKeys || rights.canSeeBackups || rights.canSeeAgents;
  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-white focus:px-4 focus:py-2">
        Skip to main content
      </a>
      <header className="border-b border-slate-300 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2">
          <AppNav rights={{ canApprove: rights.canApprove, canSeeQa: rights.canSeeQa, canSeeSettings: rights.canSeeSettings, canSeeOverview: rights.canSeeOverview,
            canSeeSecurity: rights.canSeeSecurity, canSeeCloud: rights.canSeeCloud, canSeeCompliance: rights.canSeeCompliance, canSeeShadowAi: rights.canSeeShadowAi,
            canSeeKeys: rights.canSeeKeys, canSeeBackups: rights.canSeeBackups, canSeeAgents: rights.canSeeAgents, hasSecurity }} />
          <div className="ml-auto flex flex-wrap items-center gap-3 text-sm">
            {me.kind === "staff" ? (
              <form action={selectTenant} className="flex items-center gap-2">
                <CurrentPath />
                <label htmlFor="tenant" className="font-medium">Customer</label>
                <select id="tenant" name="tenant" defaultValue={tenantId ?? ""} className="min-h-11 rounded border border-slate-500 bg-white px-2">
                  {me.tenants.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
                <button type="submit" className="min-h-11 rounded border border-slate-600 px-3 font-medium hover:bg-slate-100">Switch</button>
              </form>
            ) : (
              <span className="font-medium">{me.tenant.name}</span>
            )}
            <span>
              {me.name || me.email} <span className="text-slate-700">({me.kind === "staff" ? "IT staff" : me.is_admin ? "Admin" : "Employee"})</span>
            </span>
            <form action="/auth/logout" method="post">
              <button type="submit" className="min-h-11 rounded border border-slate-600 px-3 font-medium hover:bg-slate-100">Sign out</button>
            </form>
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="mx-auto max-w-6xl px-4 py-6">{children}</main>
    </>
  );
}

function NoAccess() {
  return (
    <main id="main" className="mx-auto max-w-md px-4 py-16">
      <h1 className="text-2xl font-semibold">Your account is not set up</h1>
      <p role="alert" className="mt-3">
        You signed in successfully, but this service does not have an IT account for you yet. Please
        contact your IT administrator.
      </p>
      <form action="/auth/logout" method="post" className="mt-6">
        <button type="submit" className="min-h-11 rounded border border-slate-600 px-4 font-medium hover:bg-slate-100">Sign out</button>
      </form>
    </main>
  );
}
