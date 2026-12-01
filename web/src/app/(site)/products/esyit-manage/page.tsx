import type { Metadata } from "next";
import Link from "next/link";
import { Actions, Cards, Limits, PageHead } from "@/components/site-ui";
import { ESYIT } from "@/content/site";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: "EsyIT Manage", description: ESYIT.summary };

export default function EsyItPage() {
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <PageHead eyebrow="Product 1 of 2" title={`${ESYIT.name}: ${ESYIT.tagline}`} lead={ESYIT.summary} />
      <p className="max-w-3xl text-slate-800"><strong>Who it is for.</strong> {ESYIT.forWho}</p>
      <Actions login={`/login/${PRODUCTS.esyit.slug}`} loginLabel={`Log in to ${ESYIT.name}`} product="esyit_manage" />

      <section className="mt-12" aria-labelledby="features">
        <h2 id="features" className="mb-4 text-2xl font-semibold">What you get</h2>
        <Cards items={ESYIT.features} />
      </section>

      <section className="mt-12" aria-labelledby="how">
        <h2 id="how" className="text-2xl font-semibold">How it works, in short</h2>
        <p className="mt-2 max-w-3xl text-slate-800">
          An employee writes what they need in Slack or Teams. EsyIT Manage sorts the request and either answers it or asks a named person to approve it. Every step is recorded.
        </p>
        <p className="mt-3"><Link href={`/products/${ESYIT.slug}/how-to-use`} className="font-medium underline">Read the step-by-step guide: how to use {ESYIT.name}</Link></p>
      </section>

      <div className="mt-12"><Limits items={ESYIT.limits} /></div>

      <section className="my-12 rounded border border-slate-300 bg-white p-6">
        <h2 className="text-xl font-semibold">Already using {ESYIT.name}?</h2>
        <p className="mt-2 text-slate-800">Use the login button above. If you need help, <Link href="/contact?kind=support&product=esyit_manage" className="underline">contact support</Link>.</p>
      </section>
    </main>
  );
}
