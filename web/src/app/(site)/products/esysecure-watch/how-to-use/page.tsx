import type { Metadata } from "next";
import Link from "next/link";
import { Actions, PageHead, Steps } from "@/components/site-ui";
import { SECURE, SECURE_MODULES } from "@/content/site";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: "How to use EsySecure Watch", description: "Step-by-step guides for each EsySecure Watch module." };

export default function SecureHowTo() {
  return (
    <main id="main" className="mx-auto max-w-4xl px-4">
      <PageHead eyebrow="EsySecure Watch" title="How to use EsySecure Watch" lead="A short guide for each module. Company administrators use this product; employees are only involved in Shadow AI Guard, where they see a notice first." />
      <nav aria-label="Modules on this page" className="rounded border border-slate-300 bg-white p-4">
        <p className="font-semibold">Jump to a module</p>
        <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-2">
          {SECURE_MODULES.map((m) => <li key={m.id}><a href={`#${m.id}`} className="underline">{m.name}</a></li>)}
        </ul>
      </nav>
      <section className="mt-8" aria-labelledby="first">
        <h2 id="first" className="text-xl font-semibold">Before you start</h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-800">
          <li>Your company is set up on a plan that includes the modules you want. Ask us if unsure.</li>
          <li>You sign in as a company administrator.</li>
          <li>For the cloud modules, someone who can create an IAM role in your AWS account.</li>
        </ul>
      </section>
      {SECURE_MODULES.map((m) => (
        <section key={m.id} id={m.id} className="mt-12 scroll-mt-4" aria-labelledby={`${m.id}-h`}>
          <h2 id={`${m.id}-h`} className="text-2xl font-semibold">{m.name}</h2>
          <p className="mt-2 text-slate-800">{m.summary}</p>
          <div className="mt-4"><Steps items={m.how} /></div>
          <p className="mt-3 rounded border border-amber-300 bg-amber-50 p-3 text-amber-950"><strong>Good to know.</strong> {m.limits}</p>
        </section>
      ))}
      <Actions login={`/login/${PRODUCTS.secure.slug}`} loginLabel={`Log in to ${SECURE.name}`} product="esysecure_watch" />
      <p className="mb-12 mt-6 text-slate-800">Want help with a set-up? <Link href="/services" className="underline">See our services</Link> or <Link href="/contact?kind=project&product=esysecure_watch" className="underline">discuss a project</Link>.</p>
    </main>
  );
}
