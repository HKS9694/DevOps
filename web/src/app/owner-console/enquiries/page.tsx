import { api } from "@/lib/backend";
import { markHandled } from "../actions";
import { button, OwnerNotice, Pill, when } from "@/components/owner-ui";
import { consoleSlug, href, type Enquiry } from "@/lib/owner";

export const metadata = { title: "Enquiries" };

export default async function Enquiries({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const s = consoleSlug(process.env.OWNER_CONSOLE_PATH)!;
  const sp = await searchParams;
  const items = (await api<{ items: Enquiry[] }>("/owner/enquiries", { query: { limit: 100 }, returnTo: href(s, "/enquiries") })).data.items;
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Enquiries</h1>
      <OwnerNotice code={sp.notice} here={href(s, "/enquiries")} />
      <ul className="mt-4 max-w-3xl space-y-3">
        {items.map((e) => (
          <li key={e.id} className="rounded border border-slate-300 bg-white p-4">
            <div className="flex flex-wrap items-center gap-2"><strong>{e.name}</strong><span>{e.email}</span>{e.company && <span>({e.company})</span>}<Pill tone={e.status === "new" ? "warn" : "plain"}>{e.status}</Pill></div>
            <p className="mt-1 text-sm text-slate-800">{e.kind}{e.product ? `, ${e.product}` : ""}, {when(e.created_at)}</p>
            <p className="mt-2 whitespace-pre-wrap">{e.message}</p>
            <div className="mt-3 flex flex-wrap gap-3">
              <a className={`${button} inline-flex items-center`} href={`${href(s, "/new")}?name=${encodeURIComponent(e.company)}&email=${encodeURIComponent(e.email)}`}>Create company from this</a>
              {e.status === "new" && <form action={markHandled}><input type="hidden" name="id" value={e.id} /><button type="submit" className={button}>Mark handled</button></form>}
            </div>
          </li>
        ))}
        {items.length === 0 && <li>No enquiries yet.</li>}
      </ul>
    </section>
  );
}
