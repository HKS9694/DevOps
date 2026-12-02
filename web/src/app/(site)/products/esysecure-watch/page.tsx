import type { Metadata } from "next";
import Link from "next/link";
import { BrowserFrame } from "@/components/browser-frame";
import { Eyebrow } from "@/components/brand";
import { Actions, DefinitionList, Hero, Limits, Roadmap, btnOutline } from "@/components/site-ui";
import { SECURE, SECURE_MODULES } from "@/content/site";
import { PRODUCTS } from "@/lib/product";
import agents from "@/assets/screens/agents.png";
import keys from "@/assets/screens/keys.png";
import overview from "@/assets/screens/overview.png";

export const metadata: Metadata = { title: "EsySecure Watch", description: SECURE.summary };

export default function SecurePage() {
  return (
    <main id="main">
      <Hero eyebrow="Product two of two" title={`${SECURE.name}: ${SECURE.tagline}`} aside={<BrowserFrame shot={overview} alt="The EsySecure Watch overview: the risk score and open findings" eager />}>
        <p className="mt-5 text-lg leading-relaxed text-mint-200">{SECURE.summary}</p>
        <Actions login={`/login/${PRODUCTS.secure.slug}`} loginLabel={`Log in to ${SECURE.name}`} product="esysecure_watch" />
      </Hero>

      <div className="mx-auto max-w-6xl px-4">
        <section className="grid gap-10 py-16 lg:grid-cols-[1fr_1.3fr]" aria-labelledby="who">
          <div>
            <Eyebrow>Who it is for</Eyebrow>
            <h2 id="who" className="mt-2 text-3xl font-bold">Administrators who need a short list</h2>
          </div>
          <p className="max-w-prose text-lg leading-relaxed text-slate-800">{SECURE.forWho}</p>
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="approach">
          <Eyebrow>How it is built</Eyebrow>
          <h2 id="approach" className="mb-8 mt-2 text-3xl font-bold">What every module has in common</h2>
          <DefinitionList items={SECURE.how} />
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="modules">
          <Eyebrow>Seven modules</Eyebrow>
          <h2 id="modules" className="mt-2 text-3xl font-bold">What each one looks at</h2>
          <p className="mt-3 max-w-2xl text-slate-800">Each module works on its own and reports into one advisory risk score. Which ones you get depends on your plan.</p>
          <ol className="mt-8 divide-y divide-mist-200 border-y border-mist-200">
            {SECURE_MODULES.map((m, i) => (
              <li key={m.id} className="grid gap-2 py-5 md:grid-cols-[3rem_1fr_2fr_auto] md:items-baseline md:gap-6">
                <span className="font-display text-sm font-bold text-leaf-700" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
                <h3 className="font-display text-lg font-bold">{m.name}</h3>
                <p className="leading-relaxed text-slate-800">{m.summary}</p>
                <Link href={`/products/${SECURE.slug}/how-to-use#${m.id}`} className="text-sm font-medium text-leaf-800 underline">How to use<span className="sr-only"> {m.name}</span></Link>
              </li>
            ))}
          </ol>
          <div className="mt-12 grid gap-8 md:grid-cols-2">
            <BrowserFrame shot={keys} alt="API Key Watch: access keys and app credentials with flags for old, unused or over-powered ones" />
            <BrowserFrame shot={agents} alt="AI Agent Firewall: tool rules and a log of what an agent asked to do" />
          </div>
          <p className="mt-3 text-sm text-slate-700">Screens use example data from a demo company.</p>
        </section>

        <Roadmap product="secure" />

        <section className="grid items-start gap-10 border-t border-mist-200 py-16 lg:grid-cols-[1.2fr_1fr]">
          <Limits items={SECURE.limits} />
          <div>
            <h2 className="text-2xl font-bold">Plans</h2>
            <p className="mt-2 text-slate-800">There is a free one-time breach check for a work email address, and plans that include more modules. We do not publish prices. Tell us about your company and we will talk you through the options.</p>
            <p className="mt-4 flex flex-wrap gap-3">
              <Link href="/contact?kind=demo&product=esysecure_watch" className={btnOutline}>Request a demo</Link>
              <Link href="/free-scan" className={btnOutline}>Try the free breach check</Link>
            </p>
          </div>
        </section>
      </div>
    </main>
  );
}
