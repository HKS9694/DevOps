import Link from "next/link";
import type { Metadata } from "next";
import { LoginPanel, Notices, loginMessage } from "@/components/login-panel";
import { PRODUCTS, landingFor, productOf, type Product } from "@/lib/product";
import { safeReturnTo } from "@/lib/safe-redirect";

export const metadata: Metadata = { title: "Log in", robots: { index: false, follow: false } };

export default async function LoginPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);
  const error = loginMessage(one(sp.error));
  const signedOut = one(sp.signedout) === "1";
  const asked = one(sp.returnTo);
  // Someone sent to sign in from a deep link (or the default "/") goes straight to the right product's sign-in.
  if (asked) {
    const returnTo = safeReturnTo(asked, "/");
    const product: Product = productOf(returnTo) ?? "esyit";
    return <LoginPanel product={product} landing={landingFor(product, returnTo)} error={error} signedOut={signedOut} />;
  }
  return (
    <main id="main" className="mx-auto flex min-h-screen max-w-2xl flex-col justify-center px-4 py-12">
      <p className="text-sm font-medium text-slate-700"><Link href="/" className="underline">Esy Shapes</Link></p>
      <h1 className="mt-1 text-2xl font-semibold">Log in</h1>
      <p className="mt-2 text-slate-700">Choose the product you use. They are separate services; your company can have one or both.</p>
      <Notices error={error} signedOut={signedOut} />
      <ul className="mt-8 grid gap-4 sm:grid-cols-2">
        {(Object.keys(PRODUCTS) as Product[]).map((k) => (
          <li key={k} className="rounded border border-slate-300 bg-white p-4">
            <h2 className="text-lg font-semibold">{PRODUCTS[k].name}</h2>
            <p className="mt-1 text-sm text-slate-700">{PRODUCTS[k].tagline}</p>
            <a href={`/login/${PRODUCTS[k].slug}`} className="mt-4 inline-flex min-h-11 items-center rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900">
              Log in to {PRODUCTS[k].name}
            </a>
          </li>
        ))}
      </ul>
    </main>
  );
}
