import { api } from "@/lib/backend";
import { when } from "@/components/owner-ui";
import { consoleSlug, href, type AuditRow } from "@/lib/owner";

export const metadata = { title: "Audit" };

export default async function Audit() {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH)!;
  const items = (await api<{ items: AuditRow[] }>("/owner/audit", { query: { limit: 100 }, returnTo: href(s, "/audit") })).data.items;
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Audit</h1>
      <p className="mt-1 text-sm text-slate-800">What you changed, newest first. Companies&apos; own activity is not listed here.</p>
      <div className="mt-3 overflow-x-auto">
        <table className="w-full min-w-[40rem] border-collapse bg-white text-left">
          <caption className="sr-only">Owner actions</caption>
          <thead><tr className="border-b border-slate-400"><th scope="col" className="p-2">When</th><th scope="col" className="p-2">Company</th><th scope="col" className="p-2">Action</th><th scope="col" className="p-2">Detail</th></tr></thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id} className="border-b border-slate-200"><td className="p-2">{when(a.created_at)}</td><td className="p-2"><a className="underline" href={href(s, `/companies/${a.tenant_id}`)}>#{a.tenant_id}</a></td><td className="p-2">{a.event}</td><td className="p-2">{a.detail}</td></tr>
            ))}
            {items.length === 0 && <tr><td colSpan={4} className="p-3">Nothing yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
