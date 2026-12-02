import { onboard } from "../actions";
import { button, field, OwnerNotice } from "@/components/owner-ui";
import { consoleSlug, href, PLANS } from "@/lib/owner";

export const metadata = { title: "Onboard a company" };

export default async function New({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH)!;
  const sp = await searchParams;
  return (
    <section aria-labelledby="h" className="max-w-xl">
      <h1 id="h" className="text-2xl font-semibold">Onboard a company</h1>
      <OwnerNotice code={sp.notice} here={href(s, "/new")} />
      <form action={onboard} className="mt-4 space-y-4">
        <div><label htmlFor="name" className="block font-medium">Company name</label><input id="name" name="name" required minLength={2} maxLength={200} defaultValue={(sp.name ?? "").slice(0, 200)} className={field} /></div>
        <div><label htmlFor="admin_email" className="block font-medium">Administrator&apos;s work email</label><input id="admin_email" name="admin_email" type="email" required maxLength={320} defaultValue={(sp.email ?? "").slice(0, 320)} autoComplete="off" className={field} /></div>
        <div><label htmlFor="admin_name" className="block font-medium">Administrator&apos;s name</label><input id="admin_name" name="admin_name" maxLength={200} autoComplete="off" className={field} /></div>
        <div><label htmlFor="plan" className="block font-medium">Plan</label><select id="plan" name="plan" defaultValue="free" className={field}>{PLANS.map((p) => <option key={p}>{p}</option>)}</select></div>
        <button type="submit" className={button}>Create company</button>
      </form>
      <p className="mt-4 text-sm text-slate-800">No password or API key is created or shown here. The administrator signs in and sets up their own connections.</p>
    </section>
  );
}
