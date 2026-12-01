import Link from "next/link";
import { Wordmark } from "@/components/brand";
import { readSession } from "@/lib/session";
import { PRODUCTS } from "@/lib/product";

const NAV = [
  { href: `/products/${PRODUCTS.esyit.slug}`, label: PRODUCTS.esyit.name },
  { href: `/products/${PRODUCTS.secure.slug}`, label: PRODUCTS.secure.name },
  { href: "/services", label: "Services" },
  { href: "/contact", label: "Contact" },
];

export default async function SiteLayout({ children }: { children: React.ReactNode }) {
  const signedIn = (await readSession()) !== null;
  const contactEmail = process.env.SITE_CONTACT_EMAIL ?? "";
  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-white focus:px-4 focus:py-2">Skip to main content</a>
      <header className="border-b border-slate-300 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <Link href="/" className="flex items-center" aria-label="EsyShapes home">
            <Wordmark className="h-11 w-auto" priority />
          </Link>
          <nav aria-label="Site" className="flex flex-wrap gap-1">
            {NAV.map((n) => (
              <Link key={n.href} href={n.href} className="inline-flex min-h-11 items-center rounded px-3 font-medium hover:bg-slate-100">{n.label}</Link>
            ))}
          </nav>
          <div className="ml-auto">
            {signedIn ? (
              <div className="flex flex-wrap gap-2">
                <Link href={PRODUCTS.esyit.home} className="inline-flex min-h-11 items-center rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Open {PRODUCTS.esyit.name}</Link>
                <Link href={PRODUCTS.secure.home} className="inline-flex min-h-11 items-center rounded border border-slate-700 px-4 font-medium hover:bg-slate-100">Open {PRODUCTS.secure.name}</Link>
              </div>
            ) : (
              <details className="relative">
                <summary className="inline-flex min-h-11 cursor-pointer list-none items-center rounded bg-leaf-700 px-5 font-medium text-white hover:bg-leaf-800">Log in</summary>
                <ul className="absolute right-0 z-10 mt-2 w-64 rounded border border-slate-300 bg-white p-2 shadow">
                  {(["esyit", "secure"] as const).map((k) => (
                    <li key={k}>
                      <a href={`/login/${PRODUCTS[k].slug}`} className="flex min-h-11 items-center rounded px-3 font-medium hover:bg-slate-100">Log in to {PRODUCTS[k].name}</a>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        </div>
      </header>
      {children}
      <footer className="mt-16 border-t border-slate-300 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap gap-x-8 gap-y-3 px-4 py-8 text-sm">
          <p className="font-semibold">EsyShapes</p>
          <nav aria-label="Footer" className="flex flex-wrap gap-x-5 gap-y-2">
            <Link href={`/products/${PRODUCTS.esyit.slug}`} className="underline">{PRODUCTS.esyit.name}</Link>
            <Link href={`/products/${PRODUCTS.secure.slug}`} className="underline">{PRODUCTS.secure.name}</Link>
            <Link href="/services" className="underline">Services</Link>
            <Link href="/contact" className="underline">Contact</Link>
            <Link href="/privacy" className="underline">Privacy</Link>
            <Link href="/terms" className="underline">Terms</Link>
          </nav>
          <p className="w-full text-slate-700">
            {contactEmail ? <>Email us at <a href={`mailto:${contactEmail}`} className="underline">{contactEmail}</a>. </> : null}
            Our products give advisory information from automated checks. They are not a guarantee, an audit or a certification.
          </p>
          <p className="w-full text-slate-700">© EsyShapes</p>
        </div>
      </footer>
    </>
  );
}
