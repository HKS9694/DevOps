import Link from "next/link";
import type { Step } from "@/content/site";

export function PageHead({ eyebrow, title, lead }: { eyebrow?: string; title: string; lead?: string }) {
  return (
    <header className="py-12">
      {eyebrow && <p className="text-sm font-medium text-slate-700">{eyebrow}</p>}
      <h1 className="mt-1 max-w-3xl text-4xl font-semibold tracking-tight">{title}</h1>
      {lead && <p className="mt-4 max-w-3xl text-lg text-slate-800">{lead}</p>}
    </header>
  );
}

export function Cards({ items }: { items: Step[] }) {
  return (
    <ul className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
      {items.map((f) => (
        <li key={f.title} className="rounded border border-slate-300 bg-white p-5">
          <h3 className="font-semibold">{f.title}</h3>
          <p className="mt-2 text-slate-800">{f.text}</p>
        </li>
      ))}
    </ul>
  );
}

export function Steps({ items }: { items: Step[] }) {
  return (
    <ol className="space-y-3">
      {items.map((s) => (
        <li key={s.title} className="rounded border border-slate-300 bg-white p-4">
          <h3 className="font-semibold">{s.title}</h3>
          <p className="mt-1 text-slate-800">{s.text}</p>
        </li>
      ))}
    </ol>
  );
}

export function Limits({ title = "What it does not do", items }: { title?: string; items: string[] }) {
  return (
    <section className="rounded border border-amber-300 bg-amber-50 p-5" aria-label={title}>
      <h2 className="text-lg font-semibold text-amber-950">{title}</h2>
      <ul className="mt-2 list-disc space-y-1 pl-5 text-amber-950">{items.map((t) => <li key={t}>{t}</li>)}</ul>
    </section>
  );
}

const btn = "inline-flex min-h-11 items-center rounded px-5 font-medium";
export function Actions({ login, loginLabel, demoKind = "demo", product }: { login: string; loginLabel: string; demoKind?: string; product: string }) {
  return (
    <div className="mt-6 flex flex-wrap gap-3">
      <a href={login} className={`${btn} bg-blue-800 text-white hover:bg-blue-900`}>{loginLabel}</a>
      <Link href={`/contact?kind=${demoKind}&product=${product}`} className={`${btn} border border-slate-700 hover:bg-slate-100`}>Request a demo</Link>
    </div>
  );
}
