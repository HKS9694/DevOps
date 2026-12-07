export type Tenant = { id: number; name: string };
export type Me =
  | { kind: "user"; email: string; name: string; is_admin: boolean; tenant: Tenant }
  | { kind: "staff"; email: string; name: string; tenants: Tenant[] };

/** Staff choose a tenant; the choice is only trusted if it is one of the tenants /me lists. */
export function pickTenant(me: Me, chosen: number | null): number | null {
  if (me.kind === "user") return null; // client users are always bound to their own tenant
  if (chosen && me.tenants.some((t) => t.id === chosen)) return chosen;
  return me.tenants[0]?.id ?? null;
}

/** What the UI offers. The backend enforces all of it again; this only hides what would fail. */
export function uiRights(me: Me) {
  const staff = me.kind === "staff";
  const admin = me.kind === "user" && me.is_admin;
  return {
    staff,
    admin,
    seesAllTickets: staff || admin,
    canResolve: staff || admin,
    canSeeAudit: staff || admin,
    canSeeQa: staff || admin,
    canSeeSettings: staff || admin,
    canSeeSecurity: admin,
    canSeeOverview: admin,
    canSeeCloud: admin,
    canSeeCompliance: admin,
    canSeeShadowAi: admin,
    canSeeKeys: admin,
    canSeeBackups: admin,
    canSeeAgents: admin,
    canSeeAlerts: admin,
    canApprove: me.kind === "user",
    canRotateKey: admin,
  };
}
