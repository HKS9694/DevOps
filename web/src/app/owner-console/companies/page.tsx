import { api } from "@/lib/backend";
import { button, field, Pill, when } from "@/components/owner-ui";
import { consoleSlug, href, PLANS, type Company } from "@/lib/owner";

export const metadata = { title: "Companies" };

export default async function Companies({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH)!;
  const sp = await searchParams;
  const q = (sp.q ?? "").slice(0, 100), status = sp.status ?? "", plan = sp.plan ?? "";
  const r = (await api<{ total: number; items: Company[] }>("/owner/companies", { query: { q, status, plan, limit: 100 }, returnTo: href(s, "/companies") })).data;
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Companies</h1>
      <form className="mt-4 flex flex-wrap items-end gap-3" role="search">
        <div><label htmlFor="q" className="block text-sm font-medium">Name</label><input id="q" name="q" defaultValue={q} className={field} /></div>
        <div><label htmlFor="status" className="block text-sm font-medium">Status</label>
          <select id="status" name="status" defaultValue={status} className={field}><option value="">Any</option><option value="active">Active</option><option value="suspended">Suspended</option></select></div>
        <div><label htmlFor="plan" className="block text-sm font-medium">Plan</label>
          <select id="plan" name="plan" defaultValue={plan} className={field}><option value="">Any</option>{PLANS.map((p) => <option key={p}>{p}</option>)}</select></div>
        <button type="submit" className={button}>Search</button>
      </form>
      <p className="mt-3 text-sm">{r.total} {r.total === 1 ? "company" : "companies"}</p>
      <div className="mt-2 overflow-x-auto">
        <table className="w-full min-w-[40rem] border-collapse bg-white text-left">
          <caption className="sr-only">Companies</caption>
          <thead><tr className="border-b border-slate-400"><th scope="col" className="p-2">Name</th><th scope="col" className="p-2">Status</th><th scope="col" className="p-2">Plan</th><th scope="col" className="p-2">Users</th><th scope="col" className="p-2">Created</th></tr></thead>
          <tbody>
            {r.items.map((c) => (
              <tr key={c.id} className="border-b border-slate-200">
                <th scope="row" className="p-2 font-medium"><a className="inline-flex min-h-11 items-center underline" href={href(s, `/companies/${c.id}`)}>{c.name}</a></th>
                <td className="p-2"><Pill tone={c.status === "active" ? "ok" : "bad"}>{c.status}</Pill></td>
                <td className="p-2 capitalize">{c.plan}</td><td className="p-2">{c.users}</td><td className="p-2">{when(c.created_at)}</td>
              </tr>
            ))}
            {r.items.length === 0 && <tr><td colSpan={5} className="p-3">No companies match.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
