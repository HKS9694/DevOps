import type { Metadata } from "next";
import Link from "next/link";
import { COMPANY, ESYIT, SECURE, SERVICES } from "@/content/site";
import { PRODUCTS } from "@/lib/product";

export const metadata: Metadata = { title: { absolute: "Esy Shapes: IT help and security checks for growing companies" } };

export default function HomePage() {
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <section className="py-14" aria-labelledby="hero">
        <h1 id="hero" className="max-w-3xl text-4xl font-semibold tracking-tight">IT help and security checks, made simple for growing companies</h1>
        <p className="mt-4 max-w-2xl text-lg text-slate-800">{COMPANY.intro}</p>
        <div className="mt-8 flex flex-wrap gap-3">
          <Link href="/contact?kind=demo" className="inline-flex min-h-11 items-center rounded bg-blue-800 px-6 font-medium text-white hover:bg-blue-900">Request a demo</Link>
          <Link href="#products" className="inline-flex min-h-11 items-center rounded border border-slate-700 px-6 font-medium hover:bg-slate-100">See our two products</Link>
        </div>
      </section>

      <section className="py-8" aria-labelledby="about">
        <h2 id="about" className="text-2xl font-semibold">Who we are</h2>
        <div className="mt-3 max-w-3xl space-y-3 text-slate-800">{COMPANY.about.map((t) => <p key={t}>{t}</p>)}</div>
        <h2 className="mt-10 text-2xl font-semibold">What we do</h2>
        <ul className="mt-4 grid gap-4 md:grid-cols-3">
          {COMPANY.does.map((d) => (
            <li key={d.title} className="rounded border border-slate-300 bg-white p-5">
              <h3 className="font-semibold">{d.title}</h3>
              <p className="mt-2 text-slate-800">{d.text}</p>
            </li>
          ))}
        </ul>
      </section>

      <section id="products" className="scroll-mt-4 py-10" aria-labelledby="products-h">
        <h2 id="products-h" className="text-2xl font-semibold">Two products, kept separate</h2>
        <p className="mt-2 max-w-3xl text-slate-800">Each product has its own page, its own login and its own menu. Use one, or both.</p>
        <ul className="mt-5 grid gap-5 md:grid-cols-2">
          <li className="flex flex-col rounded border border-slate-300 bg-white p-6">
            <h3 className="text-xl font-semibold">{ESYIT.name}</h3>
            <p className="mt-1 font-medium text-slate-700">{ESYIT.tagline}</p>
            <p className="mt-3 text-slate-800">{ESYIT.summary}</p>
            <div className="mt-auto flex flex-wrap gap-3 pt-6">
              <Link href={`/products/${ESYIT.slug}`} className="inline-flex min-h-11 items-center rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">About {ESYIT.name}</Link>
              <a href={`/login/${PRODUCTS.esyit.slug}`} className="inline-flex min-h-11 items-center rounded border border-slate-700 px-5 font-medium hover:bg-slate-100">Log in</a>
            </div>
          </li>
          <li className="flex flex-col rounded border border-slate-300 bg-white p-6">
            <h3 className="text-xl font-semibold">{SECURE.name}</h3>
            <p className="mt-1 font-medium text-slate-700">{SECURE.tagline}</p>
            <p className="mt-3 text-slate-800">{SECURE.summary}</p>
            <div className="mt-auto flex flex-wrap gap-3 pt-6">
              <Link href={`/products/${SECURE.slug}`} className="inline-flex min-h-11 items-center rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">About {SECURE.name}</Link>
              <a href={`/login/${PRODUCTS.secure.slug}`} className="inline-flex min-h-11 items-center rounded border border-slate-700 px-5 font-medium hover:bg-slate-100">Log in</a>
            </div>
          </li>
        </ul>
      </section>

      <section className="py-8" aria-labelledby="services-h">
        <h2 id="services-h" className="text-2xl font-semibold">Services</h2>
        <ul className="mt-4 grid gap-4 md:grid-cols-2">
          {SERVICES.map((s) => (
            <li key={s.id} className="rounded border border-slate-300 bg-white p-5">
              <h3 className="font-semibold">{s.title}</h3>
              <p className="mt-2 text-slate-800">{s.text}</p>
            </li>
          ))}
        </ul>
        <p className="mt-4"><Link href="/services" className="font-medium underline">More about our services</Link></p>
      </section>

      <section className="my-10 rounded border border-slate-300 bg-white p-8" aria-labelledby="cta">
        <h2 id="cta" className="text-2xl font-semibold">Talk to us</h2>
        <p className="mt-2 max-w-2xl text-slate-800">Tell us about your company and what you need. We reply to every message. We do not publish prices; we will talk you through the options.</p>
        <Link href="/contact" className="mt-5 inline-flex min-h-11 items-center rounded bg-blue-800 px-6 font-medium text-white hover:bg-blue-900">Contact us</Link>
      </section>
    </main>
  );
}
