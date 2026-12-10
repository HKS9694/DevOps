import type { Metadata } from "next";
import Link from "next/link";
import { BrowserFrame } from "@/components/browser-frame";
import { Eyebrow } from "@/components/brand";
import { Actions, DefinitionList, FlowLine, Hero, Limits, Roadmap, btnOutline, btnPrimary } from "@/components/site-ui";
import { COMPANY, ESYIT } from "@/content/site";
import { esyitEnabled } from "@/lib/features";
import { PRODUCTS } from "@/lib/product";
import approvals from "@/assets/screens/approvals.png";
import tickets from "@/assets/screens/tickets.png";

export const metadata: Metadata = { title: "EsyIT Manage", description: ESYIT.summary };

export default function EsyItPage() {
  if (!esyitEnabled()) return <ComingLater />;
  return (
    <main id="main">
      <Hero eyebrow="Product one of two" title={`${ESYIT.name}: ${ESYIT.tagline}`} aside={<BrowserFrame shot={tickets} alt="The EsyIT Manage ticket list" eager />}>
        <p className="mt-5 text-lg leading-relaxed text-mint-200">{ESYIT.summary}</p>
        <Actions login={`/login/${PRODUCTS.esyit.slug}`} loginLabel={`Log in to ${ESYIT.name}`} product="esyit_manage" />
      </Hero>

      <div className="mx-auto max-w-6xl px-4">
        <section className="grid gap-10 py-16 lg:grid-cols-[1fr_1.3fr]" aria-labelledby="who">
          <div>
            <Eyebrow>Who it is for</Eyebrow>
            <h2 id="who" className="mt-2 text-3xl font-bold">Any company that wants IT help in chat</h2>
          </div>
          <p className="max-w-prose text-lg leading-relaxed text-slate-800">{ESYIT.forWho}</p>
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="flow">
          <Eyebrow>An example</Eyebrow>
          <h2 id="flow" className="mt-2 text-3xl font-bold">What happens to a request</h2>
          <p className="mt-3 max-w-2xl text-slate-800">{COMPANY.example}</p>
          <div className="mt-10"><FlowLine items={ESYIT.flow} /></div>
          <div className="mt-12 max-w-xl"><BrowserFrame shot={approvals} alt="The approvals page: a password reset and an agent action waiting for the approver" /></div>
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="features">
          <Eyebrow>What you get</Eyebrow>
          <h2 id="features" className="mb-8 mt-2 text-3xl font-bold">How it behaves</h2>
          <DefinitionList items={ESYIT.features} />
        </section>

        <Roadmap product="esyit" />

        <section className="grid items-start gap-10 border-t border-mist-200 py-16 lg:grid-cols-[1.2fr_1fr]">
          <Limits items={ESYIT.limits} />
          <div>
            <h2 className="text-2xl font-bold">Getting started</h2>
            <p className="mt-2 text-slate-800">Most companies are ready in a day. The step-by-step guide shows what you need and what happens at each point.</p>
            <p className="mt-4 flex flex-wrap gap-3">
              <Link href={`/products/${ESYIT.slug}/how-to-use`} className={btnOutline}>How to use {ESYIT.name}</Link>
              <Link href="/contact?kind=support&product=esyit_manage" className={btnOutline}>Ask support</Link>
            </p>
          </div>
        </section>
      </div>
    </main>
  );
}

function ComingLater() {
  return (
    <main id="main" className="mx-auto max-w-3xl px-4 py-20">
      <Eyebrow>EsyIT Manage</Eyebrow>
      <h1 className="mt-2 text-4xl font-bold">Coming later</h1>
      <p className="mt-4 text-lg leading-relaxed text-slate-800">{ESYIT.summary}</p>
      <p className="mt-4 text-slate-800">It is not open for new companies yet. EsySecure Watch is available now.</p>
      <div className="mt-8 flex flex-wrap gap-3">
        <Link href={`/products/${PRODUCTS.secure.slug}`} className={btnPrimary}>See {PRODUCTS.secure.name}</Link>
        <Link href="/contact?product=esyit_manage" className={btnOutline}>Tell us you are interested</Link>
      </div>
    </main>
  );
}
