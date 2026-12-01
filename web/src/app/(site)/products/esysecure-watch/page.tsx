import type { Metadata } from "next";
import Link from "next/link";
import { Actions, Cards, Limits, PageHead } from "@/components/site-ui";
import { SECURE, SECURE_MODULES } from "@/content/site";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: "EsySecure Watch", description: SECURE.summary };

export default function SecurePage() {
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <PageHead eyebrow="Product 2 of 2" title={`${SECURE.name}: ${SECURE.tagline}`} lead={SECURE.summary} />
      <p className="max-w-3xl text-slate-800"><strong>Who it is for.</strong> {SECURE.forWho}</p>
      <Actions login={`/login/${PRODUCTS.secure.slug}`} loginLabel={`Log in to ${SECURE.name}`} product="esysecure_watch" />

      <section className="mt-12" aria-labelledby="approach">
        <h2 id="approach" className="mb-4 text-2xl font-semibold">How it is built</h2>
        <Cards items={SECURE.how} />
      </section>

      <section className="mt-12" aria-labelledby="modules">
        <h2 id="modules" className="text-2xl font-semibold">Seven modules</h2>
        <p className="mt-2 max-w-3xl text-slate-800">Each module works on its own and reports into one advisory risk score. Which ones you get depends on your plan.</p>
        <ul className="mt-5 grid gap-4 md:grid-cols-2">
          {SECURE_MODULES.map((m) => (
            <li key={m.id} className="rounded border border-slate-300 bg-white p-5">
              <h3 className="font-semibold">{m.name}</h3>
              <p className="mt-2 text-slate-800">{m.summary}</p>
              <p className="mt-3"><Link href={`/products/${SECURE.slug}/how-to-use#${m.id}`} className="text-sm font-medium underline">How to use {m.name}</Link></p>
            </li>
          ))}
        </ul>
      </section>

      <div className="mt-12"><Limits items={SECURE.limits} /></div>

      <section className="my-12 rounded border border-slate-300 bg-white p-6">
        <h2 className="text-xl font-semibold">Plans</h2>
        <p className="mt-2 max-w-3xl text-slate-800">We offer a free one-time breach check for a work email address, and plans that include more modules. We do not publish prices: <Link href="/contact?kind=demo&product=esysecure_watch" className="underline">tell us about your company</Link> and we will talk you through the options.</p>
        <p className="mt-3"><Link href="/free-scan" className="font-medium underline">Try the free work-email breach check</Link></p>
      </section>
    </main>
  );
}
