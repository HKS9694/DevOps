import type { Metadata } from "next";
import Link from "next/link";
import { Eyebrow } from "@/components/brand";
import { Timeline, btnOutline, btnPrimary } from "@/components/site-ui";
import { SECURE, SECURE_MODULES } from "@/content/site";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: "How to use EsySecure Watch", description: "Step-by-step guides for each EsySecure Watch module." };

export default function SecureHowTo() {
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <header className="pb-8 pt-12">
        <Eyebrow>EsySecure Watch</Eyebrow>
        <h1 className="mt-2 text-4xl font-bold">How to use EsySecure Watch</h1>
        <p className="mt-4 max-w-2xl text-lg leading-relaxed text-slate-800">A short guide for each module. Company administrators use this product. Employees only meet Shadow AI Guard, and they see a notice before it does anything.</p>
      </header>
      <div className="grid gap-12 lg:grid-cols-[16rem_1fr]">
        <nav aria-label="Modules on this page" className="lg:sticky lg:top-6 lg:self-start">
          <p className="text-sm font-medium uppercase tracking-[0.2em] text-leaf-700">Modules</p>
          <ul className="mt-3 space-y-1 border-l-2 border-mist-200">
            {SECURE_MODULES.map((m) => <li key={m.id}><a href={`#${m.id}`} className="-ml-0.5 inline-flex min-h-9 items-center border-l-2 border-transparent pl-4 hover:border-leaf-600 hover:text-leaf-800">{m.name}</a></li>)}
          </ul>
        </nav>
        <div>
          <section aria-labelledby="first" className="border-l-4 border-leaf-600 bg-white p-5">
            <h2 id="first" className="text-lg font-bold">Before you start</h2>
            <ul className="mt-2 list-disc space-y-1.5 pl-5 text-slate-800">
              <li>Your company is on a plan that includes the modules you want. Ask us if you are not sure.</li>
              <li>You sign in as a company administrator.</li>
              <li>For the cloud modules, you have someone who can create an IAM role in your AWS account.</li>
            </ul>
          </section>
          {SECURE_MODULES.map((m) => (
            <section key={m.id} id={m.id} className="mt-16 scroll-mt-6" aria-labelledby={`${m.id}-h`}>
              <h2 id={`${m.id}-h`} className="text-3xl font-bold">{m.name}</h2>
              <p className="mt-2 max-w-prose text-lg leading-relaxed text-slate-800">{m.summary}</p>
              <div className="mt-8"><Timeline items={m.how} /></div>
              <p className="mt-6 max-w-prose border-l-4 border-forest-800 bg-mist-100 p-4 text-slate-800"><strong>Good to know.</strong> {m.limits}</p>
            </section>
          ))}
          <div className="mt-16 flex flex-wrap gap-3">
            <a href={`/login/${PRODUCTS.secure.slug}`} className={btnPrimary}>Log in to {SECURE.name}</a>
            <Link href="/contact?kind=project&product=esysecure_watch" className={btnOutline}>Discuss a project</Link>
          </div>
          <p className="mt-4 text-slate-800">Want help with a set-up? <Link href="/services" className="font-medium text-leaf-800 underline">See our services</Link>.</p>
        </div>
      </div>
    </main>
  );
}
