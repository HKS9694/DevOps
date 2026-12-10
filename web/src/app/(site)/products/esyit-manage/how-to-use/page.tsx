import type { Metadata } from "next";
import Link from "next/link";
import { Eyebrow } from "@/components/brand";
import { Timeline, btnPrimary, btnOutline } from "@/components/site-ui";
import { ESYIT } from "@/content/site";
import { notFound } from "next/navigation";
import { esyitEnabled } from "@/lib/features";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: "How to use EsyIT Manage", description: "A step-by-step guide to setting up and using EsyIT Manage." };

export default function EsyItHowTo() {
  if (!esyitEnabled()) notFound();
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <header className="pb-8 pt-12">
        <Eyebrow>EsyIT Manage</Eyebrow>
        <h1 className="mt-2 text-4xl font-bold">How to use EsyIT Manage</h1>
        <p className="mt-4 max-w-2xl text-lg leading-relaxed text-slate-800">From set-up to the first approved request. Most companies get there in a day.</p>
      </header>
      <div className="grid gap-12 pb-4 lg:grid-cols-[1fr_20rem]">
        <section aria-labelledby="steps">
          <h2 id="steps" className="mb-8 text-2xl font-bold">Step by step</h2>
          <Timeline items={ESYIT.howToUse} />
        </section>
        <div className="space-y-6 lg:sticky lg:top-6 lg:self-start">
          <section className="border-l-4 border-leaf-600 bg-white p-5" aria-labelledby="need">
            <h2 id="need" className="text-lg font-bold">What you need</h2>
            <ul className="mt-2 list-disc space-y-1.5 pl-5 text-slate-800">
              <li>A company login on Microsoft 365 or Google Workspace.</li>
              <li>Slack or Microsoft Teams, where staff will ask for help.</li>
              <li>One administrator, and each person&apos;s manager named.</li>
            </ul>
          </section>
          <section className="border-l-4 border-forest-800 bg-mist-100 p-5" aria-labelledby="safe">
            <h2 id="safe" className="text-lg font-bold">How it stays safe</h2>
            <ul className="mt-2 list-disc space-y-1.5 pl-5 text-slate-800">
              <li>A named approver decides risky requests. Nobody approves their own, and requests expire.</li>
              <li>Passwords are never set, sent or stored. A reset points to your provider&apos;s own page.</li>
              <li>Secrets pasted into a request are removed before it is saved.</li>
              <li>With no approver available, the request goes to your IT team.</li>
            </ul>
          </section>
        </div>
      </div>
      <div className="mb-4 mt-12 flex flex-wrap gap-3">
        <a href={`/login/${PRODUCTS.esyit.slug}`} className={btnPrimary}>Log in to {ESYIT.name}</a>
        <Link href="/contact?kind=demo&product=esyit_manage" className={btnOutline}>Request a demo</Link>
      </div>
      <p className="text-slate-800">Stuck on a step? <Link href="/contact?kind=support&product=esyit_manage" className="font-medium text-leaf-800 underline">Ask our support team</Link> or <Link href="/services" className="font-medium text-leaf-800 underline">see our services</Link>.</p>
    </main>
  );
}
