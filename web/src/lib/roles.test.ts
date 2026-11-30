import { describe, expect, it } from "vitest";
import { pickTenant, uiRights, type Me } from "./roles";

const employee: Me = { kind: "user", email: "e@x.com", name: "E", is_admin: false, tenant: { id: 1, name: "A" } };
const admin: Me = { ...employee, is_admin: true } as Me;
const staff: Me = { kind: "staff", email: "s@it.example", name: "S", tenants: [{ id: 5, name: "Five" }, { id: 7, name: "Seven" }] };

describe("uiRights", () => {
  it("employees: own tickets and approvals only", () => {
    expect(uiRights(employee)).toMatchObject({ canApprove: true, seesAllTickets: false, canResolve: false, canSeeAudit: false, canSeeQa: false, canSeeSettings: false, canRotateKey: false });
  });
  it("admins: everything for their tenant, including key rotation", () => {
    expect(uiRights(admin)).toMatchObject({ canApprove: true, seesAllTickets: true, canResolve: true, canSeeAudit: true, canSeeQa: true, canSeeSettings: true, canRotateKey: true });
  });
  it("staff: read and resolve, but never approve or rotate keys", () => {
    expect(uiRights(staff)).toMatchObject({ canApprove: false, seesAllTickets: true, canResolve: true, canSeeAudit: true, canSeeQa: true, canSeeSettings: true, canRotateKey: false });
  });
});

describe("pickTenant", () => {
  it("client users never choose a tenant", () => expect(pickTenant(employee, 99)).toBeNull());
  it("accepts only tenants the staff member is assigned to", () => {
    expect(pickTenant(staff, 7)).toBe(7);
    expect(pickTenant(staff, 1)).toBe(5); // not assigned: fall back to the first assigned
    expect(pickTenant(staff, null)).toBe(5);
  });
  it("staff with no assignments get no tenant", () => {
    expect(pickTenant({ ...staff, tenants: [] } as Me, 5)).toBeNull();
  });
});
