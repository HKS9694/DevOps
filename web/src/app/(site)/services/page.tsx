import type { Metadata } from "next";
import Link from "next/link";
import { PageHead } from "@/components/site-ui";
import { SERVICES } from "@/content/site";

export const metadata: Metadata = { title: "Services: support and projects", description: "Support and project work from Esy Shapes, around EsyIT Manage and EsySecure Watch." };

export default function ServicesPage() {
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <PageHead title="Services" lead="The products work on their own. If you want a hand, we also help with set-up, support and project work." />
      <div className="grid gap-6 md:grid-cols-2">
        {SERVICES.map((s) => (
          <section key={s.id} id={s.id} className="flex flex-col rounded border border-slate-300 bg-white p-6" aria-labelledby={`${s.id}-h`}>
            <h2 id={`${s.id}-h`} className="text-2xl font-semibold">{s.title}</h2>
            <p className="mt-2 text-slate-800">{s.text}</p>
            <ul className="mt-4 list-disc space-y-1 pl-5 text-slate-800">{s.items.map((i) => <li key={i}>{i}</li>)}</ul>
            <Link href={`/contact?kind=${s.id === "support" ? "support" : "project"}`} className="mt-auto inline-flex min-h-11 w-fit items-center rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900 mt-6">
              {s.id === "support" ? "Ask about support" : "Discuss a project"}
            </Link>
          </section>
        ))}
      </div>
      <section className="my-12 rounded border border-slate-300 bg-white p-6" aria-labelledby="how">
        <h2 id="how" className="text-xl font-semibold">How it works</h2>
        <ol className="mt-3 list-decimal space-y-2 pl-5 text-slate-800">
          <li>You tell us what you need through the <Link href="/contact" className="underline">contact form</Link>.</li>
          <li>We reply, ask a few questions, and agree what we will do and what it costs. We do not publish prices.</li>
          <li>We do the work, and you stay in control: nothing risky happens without a named person approving it.</li>
        </ol>
        <p className="mt-4 text-slate-800">Already a customer? Raise a ticket inside EsyIT Manage, or use the form above for anything else.</p>
      </section>
    </main>
  );
}
