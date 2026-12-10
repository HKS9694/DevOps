import type { Metadata } from "next";
import Link from "next/link";
import { BrowserFrame } from "@/components/browser-frame";
import { Eyebrow } from "@/components/brand";
import { Hero, btnGhostOnDark, btnOnDark, btnOutline, btnPrimary } from "@/components/site-ui";
import { COMPANY, ESYIT, SECURE, SERVICES, WHY } from "@/content/site";
import { esyitEnabled } from "@/lib/features";
import { PRODUCTS } from "@/lib/product";
import approvals from "@/assets/screens/approvals.png";
import overview from "@/assets/screens/overview.png";
import tickets from "@/assets/screens/tickets.png";

export const metadata: Metadata = { title: { absolute: "EsyShapes: IT help and security checks" } };

export default function HomePage() {
  return (
    <main id="main">
      <Hero
        eyebrow={COMPANY.tagline}
        title={COMPANY.heroTitle}
        aside={
          <div className="relative pb-6 lg:pb-14">
            <BrowserFrame shot={tickets} alt="The EsyIT Manage ticket list, showing requests from staff and their status" eager />
            <BrowserFrame shot={approvals} alt="The EsyIT Manage approvals page with a password reset waiting for a manager" className="mt-4 w-3/4 sm:ml-auto lg:absolute lg:-bottom-2 lg:right-[-1rem] lg:mt-0 lg:w-[68%]" eager />
          </div>
        }
      >
        <p className="mt-5 text-lg leading-relaxed text-mint-200">{COMPANY.heroText}</p>
        <div className="mt-8 flex flex-wrap gap-3">
          <Link href="/contact?kind=demo" className={btnOnDark}>Request a demo</Link>
          <a href="#products" className={btnGhostOnDark}>See the two products</a>
        </div>
        <p className="mt-6 text-sm text-mint-200/80">Screens shown use example data from a demo company.</p>
      </Hero>

      <div className="mx-auto max-w-6xl px-4">
        <section className="grid gap-12 py-20 lg:grid-cols-[1.2fr_1fr]" aria-labelledby="about">
          <div>
            <Eyebrow>Who we are</Eyebrow>
            <h2 id="about" className="mt-2 text-3xl font-bold">{COMPANY.intro}</h2>
            <div className="mt-5 max-w-prose space-y-3 text-lg leading-relaxed text-slate-800">{COMPANY.about.map((t) => <p key={t}>{t}</p>)}</div>
          </div>
          <div className="self-start border-l-4 border-leaf-600 bg-white p-6">
            <h3 className="mb-3 text-sm font-medium uppercase tracking-[0.2em] text-leaf-700">At a glance</h3>
            <dl>
              {COMPANY.glance.map((g) => (
                <div key={g.k} className="border-t border-mist-200 py-3 first:border-0 first:pt-0">
                  <dt className="text-sm text-slate-700">{g.k}</dt>
                  <dd className="font-medium">{g.v}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="does">
          <Eyebrow>What we do</Eyebrow>
          <h2 id="does" className="mt-2 text-3xl font-bold">Products, help and projects</h2>
          <dl className="mt-8 grid gap-x-10 gap-y-8 md:grid-cols-3">
            {COMPANY.does.map((d) => (
              <div key={d.title} className="border-t-2 border-forest-800 pt-4">
                <dt className="font-display text-xl font-bold">{d.title}</dt>
                <dd className="mt-2 leading-relaxed text-slate-800">{d.text}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section id="products" className="scroll-mt-4 border-t border-mist-200 py-16" aria-labelledby="products-h">
          <Eyebrow>Our products</Eyebrow>
          <h2 id="products-h" className="mt-2 text-3xl font-bold">Two products, kept separate</h2>
          <p className="mt-3 max-w-2xl text-lg text-slate-800">Each has its own page, its own login and its own menu. Use one, or both.</p>

          <div className="mt-12 grid items-center gap-10 lg:grid-cols-2">
            <BrowserFrame shot={tickets} alt="The EsyIT Manage dashboard: tickets from staff with their status" />
            <div>
              <Eyebrow>Product one</Eyebrow>
              <h3 className="mt-2 text-3xl font-bold">{ESYIT.name}</h3>
              <p className="mt-1 text-lg font-medium text-slate-700">{ESYIT.tagline}</p>
              <p className="mt-4 max-w-prose leading-relaxed text-slate-800">{ESYIT.summary}</p>
              <p className="mt-4 max-w-prose border-l-2 border-mist-200 pl-4 text-slate-700">{COMPANY.example}</p>
              <div className="mt-6 flex flex-wrap gap-3">
                <Link href={`/products/${ESYIT.slug}`} className={btnPrimary}>About {ESYIT.name}</Link>
                {esyitEnabled() ? <a href={`/login/${PRODUCTS.esyit.slug}`} className={btnOutline}>Log in</a> : <span className="inline-flex min-h-11 items-center px-2 font-medium text-slate-700">Coming later</span>}
              </div>
            </div>
          </div>

          <div className="mt-20 grid items-center gap-10 lg:grid-cols-2">
            <div className="lg:order-2">
              <BrowserFrame shot={overview} alt="The EsySecure Watch overview: the risk score and the list of findings" />
            </div>
            <div className="lg:order-1">
              <Eyebrow>Product two</Eyebrow>
              <h3 className="mt-2 text-3xl font-bold">{SECURE.name}</h3>
              <p className="mt-1 text-lg font-medium text-slate-700">{SECURE.tagline}</p>
              <p className="mt-4 max-w-prose leading-relaxed text-slate-800">{SECURE.summary}</p>
              <ul className="mt-4 max-w-prose list-disc space-y-1.5 pl-5 text-slate-800">
                <li>Open a finding and it tells you which setting is wrong in your AWS account, and how to change it.</li>
                <li>A staff email address in a known breach shows up as an alert, not as a surprise later.</li>
                <li>Which modules you get depends on your plan.</li>
              </ul>
              <div className="mt-6 flex flex-wrap gap-3">
                <Link href={`/products/${SECURE.slug}`} className={btnPrimary}>About {SECURE.name}</Link>
                <a href={`/login/${PRODUCTS.secure.slug}`} className={btnOutline}>Log in</a>
              </div>
            </div>
          </div>
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="why-h">
          <Eyebrow>Why EsyShapes</Eyebrow>
          <h2 id="why-h" className="mt-2 text-3xl font-bold">How our products behave</h2>
          <p className="mt-3 max-w-2xl text-lg text-slate-800">These are things the products do today, not promises about results.</p>
          <dl className="mt-8 divide-y divide-mist-200 border-y border-mist-200">
            {WHY.map((w) => (
              <div key={w.title} className="grid gap-1 py-5 md:grid-cols-[1fr_2fr] md:gap-8">
                <dt className="font-display text-lg font-bold">{w.title}</dt>
                <dd className="max-w-prose leading-relaxed text-slate-800">{w.text}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section className="border-t border-mist-200 py-16" aria-labelledby="services-h">
          <Eyebrow>Services</Eyebrow>
          <h2 id="services-h" className="mt-2 text-3xl font-bold">If you want a hand</h2>
          <div className="mt-8 grid gap-10 md:grid-cols-2">
            {SERVICES.map((s) => (
              <div key={s.id} className="border-t-2 border-forest-800 pt-4">
                <h3 className="font-display text-xl font-bold">{s.title}</h3>
                <p className="mt-2 max-w-prose leading-relaxed text-slate-800">{s.text}</p>
              </div>
            ))}
          </div>
          <p className="mt-6"><Link href="/services" className="font-medium text-leaf-800 underline">What each service covers</Link></p>
        </section>
      </div>

      <section className="relative overflow-hidden bg-forest-900 text-white" aria-labelledby="cta">
        <div className="relative mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-6 px-4 py-14">
          <div className="max-w-xl">
            <h2 id="cta" className="text-3xl font-bold text-white">Tell us what you run today.</h2>
            <p className="mt-2 text-mint-200">We reply to every message. We do not publish prices, so we will talk you through the options.</p>
          </div>
          <Link href="/contact" className={btnOnDark}>Contact us</Link>
        </div>
      </section>
    </main>
  );
}
