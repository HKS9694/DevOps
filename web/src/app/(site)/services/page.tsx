import type { Metadata } from "next";
import Link from "next/link";
import { Eyebrow } from "@/components/brand";
import { PageHead, btnPrimary } from "@/components/site-ui";
import { SERVICES } from "@/content/site";

export const metadata: Metadata = { title: "Services: support and projects", description: "Support and project work from EsyShapes, around EsyIT Manage and EsySecure Watch." };

export default function ServicesPage() {
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <PageHead eyebrow="Services" title="Help with set-up, support and projects" lead="The products work on their own. If you would like a hand, this is what we do." />
      <div className="divide-y divide-mist-200 border-y border-mist-200">
        {SERVICES.map((s, i) => (
          <section key={s.id} id={s.id} className="grid gap-6 py-12 md:grid-cols-[1fr_1.4fr]" aria-labelledby={`${s.id}-h`}>
            <div>
              <p className="font-display text-sm font-bold text-leaf-700" aria-hidden="true">{String(i + 1).padStart(2, "0")}</p>
              <h2 id={`${s.id}-h`} className="mt-1 text-3xl font-bold">{s.title}</h2>
              <p className="mt-3 max-w-sm leading-relaxed text-slate-800">{s.text}</p>
              <Link href={`/contact?kind=${s.id === "support" ? "support" : "project"}`} className={`${btnPrimary} mt-6`}>{s.id === "support" ? "Ask about support" : "Discuss a project"}</Link>
            </div>
            <ul className="space-y-3 self-center">
              {s.items.map((it) => <li key={it} className="border-l-2 border-leaf-600 pl-4 leading-relaxed text-slate-800">{it}</li>)}
            </ul>
          </section>
        ))}
      </div>
      <section className="grid gap-8 py-14 md:grid-cols-[1fr_1.4fr]" aria-labelledby="how">
        <div><Eyebrow>How it works</Eyebrow><h2 id="how" className="mt-2 text-2xl font-bold">From a message to the work</h2></div>
        <ol className="max-w-prose list-decimal space-y-3 pl-5 leading-relaxed text-slate-800">
          <li>You tell us what you need through the <Link href="/contact" className="font-medium text-leaf-800 underline">contact form</Link>.</li>
          <li>We reply with questions, then agree what we will do and what it costs. We do not publish prices.</li>
          <li>We do the work. Nothing risky happens without a named person approving it.</li>
        </ol>
        <p className="text-slate-800 md:col-start-2">Already a customer? Raise a ticket inside EsyIT Manage, and use the form for anything else.</p>
      </section>
    </main>
  );
}
