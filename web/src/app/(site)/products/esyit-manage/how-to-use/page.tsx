import type { Metadata } from "next";
import Link from "next/link";
import { Actions, PageHead, Steps } from "@/components/site-ui";
import { ESYIT } from "@/content/site";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: "How to use EsyIT Manage", description: "A step-by-step guide to setting up and using EsyIT Manage." };

export default function EsyItHowTo() {
  return (
    <main id="main" className="mx-auto max-w-4xl px-4">
      <PageHead eyebrow="EsyIT Manage" title="How to use EsyIT Manage" lead="From set-up to your first approved request. Most companies are ready in a day." />
      <section aria-labelledby="need">
        <h2 id="need" className="text-xl font-semibold">What you need</h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-800">
          <li>A company login with Microsoft 365 or Google Workspace.</li>
          <li>Slack or Microsoft Teams, where employees will ask for help.</li>
          <li>One person to act as administrator, and each employee&apos;s manager named.</li>
        </ul>
      </section>
      <section className="mt-10" aria-labelledby="steps">
        <h2 id="steps" className="mb-4 text-xl font-semibold">Step by step</h2>
        <Steps items={ESYIT.howToUse} />
      </section>
      <section className="mt-10 rounded border border-slate-300 bg-white p-5" aria-labelledby="safe">
        <h2 id="safe" className="text-xl font-semibold">How we keep it safe</h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-800">
          <li>Risky actions always go to a named approver. Nobody approves their own request, and approvals expire.</li>
          <li>Passwords are never set, sent or stored. A reset points the person to your provider&apos;s own reset page.</li>
          <li>Secrets that someone pastes into a request are removed before it is saved.</li>
          <li>If there is no approver, the request goes to a person on your IT team instead of being done automatically.</li>
        </ul>
      </section>
      <Actions login={`/login/${PRODUCTS.esyit.slug}`} loginLabel={`Log in to ${ESYIT.name}`} product="esyit_manage" />
      <p className="mb-12 mt-6 text-slate-800">Stuck on a step? <Link href="/contact?kind=support&product=esyit_manage" className="underline">Ask our support team</Link> or <Link href="/services" className="underline">see our services</Link>.</p>
    </main>
  );
}
