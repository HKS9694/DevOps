import { getContext } from "@/lib/me";

export default async function Home() {
  const { me, tenantId } = await getContext();
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Welcome{me.name ? `, ${me.name}` : ""}</h1>
      <dl className="mt-4 grid max-w-md grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        <dt className="font-medium">Email</dt><dd>{me.email}</dd>
        <dt className="font-medium">Role</dt><dd>{me.kind === "staff" ? "IT staff" : me.is_admin ? "Admin" : "Employee"}</dd>
        {me.kind === "user" && (<><dt className="font-medium">Company</dt><dd>{me.tenant.name}</dd></>)}
        {me.kind === "staff" && (<><dt className="font-medium">Customer</dt><dd>{me.tenants.find((t) => t.id === tenantId)?.name ?? "none assigned"}</dd></>)}
      </dl>
    </section>
  );
}
