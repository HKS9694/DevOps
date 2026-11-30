import "server-only";
import { cache } from "react";
import { cookies } from "next/headers";
import { api } from "./backend";
import { config } from "./config";
import { pickTenant } from "./roles";
import { seal, unseal } from "./seal";

export type { Me, Tenant } from "./roles";
import type { Me } from "./roles";

export const getMe = cache(async (): Promise<Me> => (await api<Me>("/me")).data);

const TENANT_COOKIE = "it_tenant";

export const getContext = cache(async () => {
  const me = await getMe();
  const raw = (await cookies()).get(TENANT_COOKIE)?.value;
  const data = await unseal<{ t?: number }>(raw, config().authSecret, "tenant");
  const tenantId = pickTenant(me, typeof data?.t === "number" ? data.t : null);
  return { me, tenantId };
});

export async function rememberTenant(id: number): Promise<void> {
  const value = await seal({ t: id }, config().authSecret, "tenant", 60 * 60 * 24 * 30);
  (await cookies()).set(TENANT_COOKIE, value, {
    httpOnly: true, secure: config().https, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 30,
  });
}
