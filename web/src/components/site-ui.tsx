import Link from "next/link";
import { CircuitPattern, Eyebrow } from "@/components/brand";
import { ROADMAP, type Step } from "@/content/site";

export const btnPrimary = "inline-flex min-h-11 items-center justify-center rounded bg-leaf-700 px-6 font-medium text-white hover:bg-leaf-800";
export const btnOutline = "inline-flex min-h-11 items-center justify-center rounded border border-forest-800 px-6 font-medium text-forest-950 hover:bg-mist-100";
export const btnOnDark = "inline-flex min-h-11 items-center justify-center rounded bg-mint-400 px-6 font-medium text-forest-950 hover:bg-mint-200";
export const btnGhostOnDark = "inline-flex min-h-11 items-center justify-center rounded border border-white/50 px-6 font-medium text-white hover:bg-white/10";

/** The deep-green band at the top of a page. */
export function Hero({ eyebrow, title, children, aside }: { eyebrow: string; title: string; children: React.ReactNode; aside?: React.ReactNode }) {
  return (
    <section className="relative overflow-hidden bg-forest-800 text-white">
      <CircuitPattern className="absolute inset-y-0 right-0 h-full w-full max-w-3xl text-mint-400/10" />
      <div className={`relative mx-auto max-w-6xl px-4 py-14 lg:py-20 ${aside ? "grid items-center gap-12 lg:grid-cols-[1fr_1.1fr]" : ""}`}>
        <div className="max-w-xl">
          <Eyebrow onDark>{eyebrow}</Eyebrow>
          <h1 className="mt-4 text-4xl font-bold leading-[1.08] text-white sm:text-5xl">{title}</h1>
          {children}
        </div>
        {aside}
      </div>
    </section>
  );
}

/** A plain page title for pages that do not need a band (contact, legal). */
export function PageHead({ eyebrow, title, lead }: { eyebrow?: string; title: string; lead?: string }) {
  return (
    <header className="pb-6 pt-12">
      {eyebrow && <Eyebrow>{eyebrow}</Eyebrow>}
      <h1 className="mt-2 max-w-3xl text-4xl font-bold">{title}</h1>
      {lead && <p className="mt-4 max-w-2xl text-lg leading-relaxed text-slate-800">{lead}</p>}
    </header>
  );
}

/** Title on the left, text on the right, a thin rule between rows. Reads like a list in a printed brochure. */
export function DefinitionList({ items }: { items: Step[] }) {
  return (
    <dl className="divide-y divide-mist-200 border-y border-mist-200">
      {items.map((f) => (
        <div key={f.title} className="grid gap-1 py-5 md:grid-cols-[1fr_2fr] md:gap-8">
          <dt className="font-display text-lg font-bold">{f.title}</dt>
          <dd className="max-w-prose leading-relaxed text-slate-800">{f.text}</dd>
        </div>
      ))}
    </dl>
  );
}

/** A horizontal line with a node for each step, echoing the circuit nodes in the logo. Stacks on a phone. */
export function FlowLine({ items }: { items: Step[] }) {
  return (
    <ol className="grid gap-8 md:grid-cols-4 md:gap-6">
      {items.map((s, i) => (
        <li key={s.title} className="relative border-l-2 border-leaf-600/40 pl-6 md:border-l-0 md:border-t-2 md:pl-0 md:pt-6">
          <span className="absolute -left-[9px] top-0 size-4 rounded-full border-2 border-leaf-600 bg-white md:-top-[9px] md:left-0" aria-hidden="true" />
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-leaf-700">Step {i + 1}</p>
          <h3 className="mt-1 font-display text-lg font-bold">{s.title}</h3>
          <p className="mt-1 text-slate-800">{s.text}</p>
        </li>
      ))}
    </ol>
  );
}

/** Numbered steps joined by a vertical line, for the how-to pages. */
export function Timeline({ items }: { items: Step[] }) {
  return (
    <ol className="relative space-y-8 border-l-2 border-mist-200 pl-8">
      {items.map((s, i) => (
        <li key={s.title} className="relative">
          <span className="absolute -left-[45px] top-0 flex size-8 items-center justify-center rounded-full bg-forest-800 font-display text-sm font-bold text-white" aria-hidden="true">{i + 1}</span>
          <h3 className="font-display text-lg font-bold">{s.title}</h3>
          <p className="mt-1 max-w-prose leading-relaxed text-slate-800">{s.text}</p>
        </li>
      ))}
    </ol>
  );
}

/** What the product does not do. Quiet, but always there. */
export function Roadmap({ product }: { product: "esyit" | "secure" }) {
  const items = ROADMAP.filter((r) => r.product === product);
  return (
    <section className="border-t border-mist-200 py-16" aria-labelledby="coming-next">
      <Eyebrow>Coming next</Eyebrow>
      <h2 id="coming-next" className="mb-3 mt-2 text-3xl font-bold">Planned, not available yet</h2>
      <p className="mb-8 max-w-2xl text-slate-800">These are decided but not built. No dates are promised. Each moves to the product description when it is ready to use.</p>
      <DefinitionList items={items} />
    </section>
  );
}

export function Limits({ title = "What it does not do", items }: { title?: string; items: string[] }) {
  return (
    <aside className="border-l-4 border-forest-800 bg-mist-100 p-6" aria-label={title}>
      <h2 className="text-lg font-bold">{title}</h2>
      <ul className="mt-2 list-disc space-y-1.5 pl-5 text-slate-800">{items.map((t) => <li key={t}>{t}</li>)}</ul>
    </aside>
  );
}

export function Actions({ login, loginLabel, product }: { login: string; loginLabel: string; product: string }) {
  return (
    <div className="mt-7 flex flex-wrap gap-3">
      <a href={login} className={btnOnDark}>{loginLabel}</a>
      <Link href={`/contact?kind=demo&product=${product}`} className={btnGhostOnDark}>Request a demo</Link>
    </div>
  );
}
