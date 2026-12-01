import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { StatusBadge } from "@/components/badge";
import { api, ApiError } from "@/lib/backend";
import { CATEGORY_LABEL, CATEGORY_OPTIONS, STATUS_LABEL, STATUS_OPTIONS, cleanFilters, excerpt, formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";

export const metadata: Metadata = { title: "Tickets" };

type Ticket = { id: number; category: string; status: string; text: string; created_at: string; requester_name?: string };
const PAGE = 20;

export default async function TicketsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me, tenantId } = await getContext();
  const rights = uiRights(me);
  const f = cleanFilters(await searchParams);
  if (me.kind === "staff" && !tenantId) return <p role="status">No customers are assigned to you yet.</p>;

  let tickets: Ticket[] = [];
  let total = 0;
  try {
    const res = await api<Ticket[]>("/tickets", {
      tenantId,
      returnTo: "/tickets",
      query: { status: f.status, category: f.category, q: f.q, limit: PAGE, offset: (f.page - 1) * PAGE, order: "desc" },
    });
    tickets = res.data;
    total = Number(res.headers.get("X-Total-Count") ?? tickets.length);
  } catch (e) {
    if (e instanceof ApiError && (e.status === 403 || e.status === 404)) notFound();
    throw e;
  }

  const first = total === 0 ? 0 : (f.page - 1) * PAGE + 1;
  const last = (f.page - 1) * PAGE + tickets.length;
  const filtered = Boolean(f.status || f.category || f.q);
  const link = (page: number) => {
    const p = new URLSearchParams();
    if (f.status) p.set("status", f.status);
    if (f.category) p.set("category", f.category);
    if (f.q) p.set("q", f.q);
    if (page > 1) p.set("page", String(page));
    const s = p.toString();
    return s ? `/tickets?${s}` : "/tickets";
  };

  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">{rights.seesAllTickets ? "Tickets" : "My tickets"}</h1>

      <form method="get" action="/tickets" role="search" aria-label="Filter tickets" className="mt-4 grid gap-3 rounded border border-slate-300 bg-white p-4 sm:grid-cols-2 lg:grid-cols-[2fr_1fr_1fr_auto] lg:items-end">
        <div>
          <label htmlFor="q" className="block text-sm font-medium">Search</label>
          <input id="q" name="q" type="search" defaultValue={f.q} maxLength={100} className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
        </div>
        <div>
          <label htmlFor="status" className="block text-sm font-medium">Status</label>
          <select id="status" name="status" defaultValue={f.status} className="mt-1 min-h-11 w-full rounded border border-slate-500 bg-white px-2">
            <option value="">All</option>
            {STATUS_OPTIONS.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="category" className="block text-sm font-medium">Category</label>
          <select id="category" name="category" defaultValue={f.category} className="mt-1 min-h-11 w-full rounded border border-slate-500 bg-white px-2">
            <option value="">All</option>
            {CATEGORY_OPTIONS.map((c) => <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>)}
          </select>
        </div>
        <div className="flex gap-2">
          <button type="submit" className="min-h-11 rounded bg-leaf-700 px-4 font-medium text-white hover:bg-leaf-800">Apply filters</button>
          {filtered && <Link href="/tickets" className="inline-flex min-h-11 items-center rounded border border-slate-600 px-4 font-medium hover:bg-slate-100">Clear</Link>}
        </div>
      </form>

      <p role="status" className="mt-4 text-sm text-slate-800">
        {total === 0 ? "No tickets found." : `Showing ${first}–${last} of ${total}`}
      </p>

      {tickets.length > 0 && (
        <>
          <table className="mt-2 hidden w-full border-collapse bg-white text-left md:table">
            <caption className="sr-only">Tickets, newest first</caption>
            <thead>
              <tr className="border-b border-slate-400 text-sm">
                <th scope="col" className="px-3 py-2">#</th>
                <th scope="col" className="px-3 py-2">Request</th>
                <th scope="col" className="px-3 py-2">Category</th>
                <th scope="col" className="px-3 py-2">Status</th>
                {rights.seesAllTickets && <th scope="col" className="px-3 py-2">Requested by</th>}
                <th scope="col" className="px-3 py-2">Created</th>
              </tr>
            </thead>
            <tbody>
              {tickets.map((t) => (
                <tr key={t.id} className="border-b border-slate-200 align-top">
                  <td className="px-3 py-2">{t.id}</td>
                  <td className="max-w-md px-3 py-2"><Link href={`/tickets/${t.id}`} className="font-medium text-leaf-800 underline">{excerpt(t.text)}</Link></td>
                  <td className="px-3 py-2">{CATEGORY_LABEL[t.category] ?? t.category}</td>
                  <td className="px-3 py-2"><StatusBadge status={t.status} /></td>
                  {rights.seesAllTickets && <td className="px-3 py-2">{t.requester_name}</td>}
                  <td className="px-3 py-2 whitespace-nowrap">{formatDate(t.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <ul className="mt-2 space-y-3 md:hidden" aria-label="Tickets, newest first">
            {tickets.map((t) => (
              <li key={t.id} className="rounded border border-slate-300 bg-white p-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <Link href={`/tickets/${t.id}`} className="inline-flex min-h-11 min-w-0 items-center font-medium text-leaf-800 underline">#{t.id} {excerpt(t.text, 70)}</Link>
                  <StatusBadge status={t.status} />
                </div>
                <p className="mt-1 text-sm text-slate-800">
                  {CATEGORY_LABEL[t.category] ?? t.category}
                  {rights.seesAllTickets && t.requester_name ? ` · ${t.requester_name}` : ""} · {formatDate(t.created_at)}
                </p>
              </li>
            ))}
          </ul>
        </>
      )}

      {total > PAGE && (
        <nav aria-label="Pages" className="mt-4 flex gap-3">
          {f.page > 1 && <Link href={link(f.page - 1)} rel="prev" className="inline-flex min-h-11 items-center rounded border border-slate-600 px-4 font-medium hover:bg-slate-100">Previous page</Link>}
          {last < total && <Link href={link(f.page + 1)} rel="next" className="inline-flex min-h-11 items-center rounded border border-slate-600 px-4 font-medium hover:bg-slate-100">Next page</Link>}
        </nav>
      )}
    </section>
  );
}
