import Link from "next/link";
import { Eyebrow, Wordmark } from "@/components/brand";
import { readSession } from "@/lib/session";
import { esyitEnabled } from "@/lib/features";
import { PRODUCTS } from "@/lib/product";

const NAV = (on: boolean) => [
  { href: `/products/${PRODUCTS.esyit.slug}`, label: on ? PRODUCTS.esyit.name : `${PRODUCTS.esyit.name} (later)` },
  { href: `/products/${PRODUCTS.secure.slug}`, label: PRODUCTS.secure.name },
  { href: "/services", label: "Services" },
  { href: "/contact", label: "Contact" },
];
const link = "inline-flex min-h-11 items-center rounded px-3 font-medium text-forest-950 hover:bg-mist-100";

export default async function SiteLayout({ children }: { children: React.ReactNode }) {
  const signedIn = (await readSession()) !== null;
  const esyit = esyitEnabled();
  const contactEmail = process.env.SITE_CONTACT_EMAIL ?? "";
  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-white focus:px-4 focus:py-2">Skip to main content</a>
      <header className="border-b border-mist-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-2">
          <Link href="/" className="flex items-center" aria-label="EsyShapes home"><Wordmark className="h-11 w-auto" priority /></Link>
          <nav aria-label="Site" className="flex flex-wrap gap-1">
            {NAV(esyit).map((n) => <Link key={n.href} href={n.href} className={link}>{n.label}</Link>)}
          </nav>
          <div className="ml-auto">
            {signedIn ? (
              <div className="flex flex-wrap gap-2">
                {esyit && <Link href={PRODUCTS.esyit.home} className="inline-flex min-h-11 items-center rounded border border-forest-800 px-4 font-medium hover:bg-mist-100">Open {PRODUCTS.esyit.name}</Link>}
                <Link href={PRODUCTS.secure.home} className="inline-flex min-h-11 items-center rounded border border-forest-800 px-4 font-medium hover:bg-mist-100">Open {PRODUCTS.secure.name}</Link>
              </div>
            ) : (
              <details className="relative">
                <summary className="inline-flex min-h-11 cursor-pointer list-none items-center rounded bg-leaf-700 px-5 font-medium text-white hover:bg-leaf-800">Log in</summary>
                <ul className="absolute right-0 z-10 mt-2 w-64 rounded border border-mist-200 bg-white p-2 shadow-lg">
                  {(esyit ? (["esyit", "secure"] as const) : (["secure"] as const)).map((k) => (
                    <li key={k}><a href={`/login/${PRODUCTS[k].slug}`} className="flex min-h-11 items-center rounded px-3 font-medium hover:bg-mist-100">Log in to {PRODUCTS[k].name}</a></li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        </div>
      </header>
      {children}
      <footer className="mt-24 border-t border-mist-200 bg-mist-100">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-12 md:grid-cols-[1.4fr_1fr_1fr_1fr]">
          <div>
            <Wordmark className="h-12 w-auto" />
            <p className="mt-4 max-w-xs text-sm text-slate-700">IT help and security checks, for companies of any size.</p>
          </div>
          <nav aria-label="Products">
            <Eyebrow>Products</Eyebrow>
            <ul className="mt-3 space-y-1">
              <li><Link href={`/products/${PRODUCTS.esyit.slug}`} className="inline-flex min-h-8 items-center underline">{PRODUCTS.esyit.name}{esyit ? "" : " (coming later)"}</Link></li>
              <li><Link href={`/products/${PRODUCTS.secure.slug}`} className="inline-flex min-h-8 items-center underline">{PRODUCTS.secure.name}</Link></li>
              <li><Link href="/free-scan" className="inline-flex min-h-8 items-center underline">Free breach check</Link></li>
            </ul>
          </nav>
          <nav aria-label="Company">
            <Eyebrow>Company</Eyebrow>
            <ul className="mt-3 space-y-1">
              <li><Link href="/services" className="inline-flex min-h-8 items-center underline">Services</Link></li>
              <li><Link href="/contact" className="inline-flex min-h-8 items-center underline">Contact</Link></li>
            </ul>
          </nav>
          <nav aria-label="Legal">
            <Eyebrow>Legal</Eyebrow>
            <ul className="mt-3 space-y-1">
              <li><Link href="/privacy" className="inline-flex min-h-8 items-center underline">Privacy</Link></li>
              <li><Link href="/terms" className="inline-flex min-h-8 items-center underline">Terms</Link></li>
            </ul>
          </nav>
        </div>
        <div className="border-t border-mist-200">
          <div className="mx-auto max-w-6xl space-y-1 px-4 py-5 text-sm text-slate-700">
            {contactEmail && <p>Email us at <a href={`mailto:${contactEmail}`} className="underline">{contactEmail}</a>.</p>}
            <p>Our products give advisory information from automated checks. They are not a guarantee, an audit or a certification.</p>
            <p>© EsyShapes</p>
          </div>
        </div>
      </footer>
    </>
  );
}
