"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Mark } from "@/components/brand";
import { NavLink } from "@/components/nav-link";
import { PRODUCTS } from "@/lib/product";

export type NavRights = {
  canApprove: boolean; canSeeSettings: boolean; canSeeOverview: boolean; canSeeSecurity: boolean; canSeeCloud: boolean;
  canSeeCompliance: boolean; canSeeShadowAi: boolean; canSeeKeys: boolean; canSeeBackups: boolean; canSeeAgents: boolean; canSeeAlerts: boolean;
};

/** The EsySecure Watch menu. (EsyIT Manage, the helpdesk, is in its own repository.) */
export function AppNav({ rights }: { rights: NavRights }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 lg:flex-col lg:items-stretch lg:gap-y-4">
      <div className="flex items-center gap-4 lg:flex-col lg:items-start lg:gap-2">
        <Link href="/" className="inline-flex min-h-11 items-center" aria-label="EsyShapes website"><Mark className="h-9 w-auto" /></Link>
        <span className="border-l border-slate-300 pl-4 text-lg font-semibold lg:border-l-0 lg:pl-0">{PRODUCTS.secure.name}</span>
      </div>
      <nav aria-label="Main" className="flex flex-wrap gap-1 lg:flex-col lg:flex-nowrap">
        {rights.canSeeOverview && <NavLink href="/overview">Overview</NavLink>}
        {rights.canSeeSecurity && <NavLink href="/security">Leaked passwords</NavLink>}
        {rights.canSeeCloud && <NavLink href="/cloud">Cloud</NavLink>}
        {rights.canSeeCompliance && <NavLink href="/compliance">Readiness</NavLink>}
        {rights.canSeeShadowAi && <NavLink href="/shadow-ai">Shadow AI</NavLink>}
        {rights.canSeeKeys && <NavLink href="/keys">API keys</NavLink>}
        {rights.canSeeBackups && <NavLink href="/backups">Backups</NavLink>}
        {rights.canSeeAgents && <NavLink href="/agents">AI agents</NavLink>}
        {rights.canSeeAlerts && <NavLink href="/alerts">Alerts</NavLink>}
        {rights.canApprove && <NavLink href="/approvals">Approvals</NavLink>}
        {rights.canSeeSettings && <NavLink href="/settings">Settings</NavLink>}
      </nav>
    </div>
  );
}

/** The page the customer switcher should return to (kept current as the person navigates). */
export function CurrentPath() {
  const path = usePathname();
  return <input type="hidden" name="returnTo" value={path || "/overview"} />;
}
