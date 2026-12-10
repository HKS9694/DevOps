import type { Metadata } from "next";
import { LoginPanel, Notices, loginMessage } from "@/components/login-panel";
import { LoginShell } from "@/components/login-shell";
import { esyitEnabled } from "@/lib/features";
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
    const product: Product = productOf(returnTo) ?? (esyitEnabled() ? "esyit" : "secure");
    if (product === "esyit" && !esyitEnabled()) return <LoginPanel product="secure" landing={landingFor("secure", null)} error={error} signedOut={signedOut} />;
    return <LoginPanel product={product} landing={landingFor(product, returnTo)} error={error} signedOut={signedOut} />;
  }
  if (!esyitEnabled()) return <LoginPanel product="secure" landing={landingFor("secure", null)} error={error} signedOut={signedOut} />;     // only one product to log in to
  return (
    <LoginShell wide>
      <h1 className="text-3xl font-bold">Log in</h1>
      <p className="mt-2 text-slate-700">Choose the product you use. They are separate services; your company can have one or both.</p>
      <Notices error={error} signedOut={signedOut} />
      <ul className="mt-8 grid gap-4 sm:grid-cols-2">
        {(Object.keys(PRODUCTS) as Product[]).map((k) => (
          <li key={k} className="flex flex-col rounded border border-mist-200 bg-white p-5">
            <h2 className="text-lg font-bold">{PRODUCTS[k].name}</h2>
            <p className="mt-1 text-sm text-slate-700">{PRODUCTS[k].tagline}</p>
            <a href={`/login/${PRODUCTS[k].slug}`} className="mt-5 inline-flex min-h-11 items-center justify-center rounded bg-leaf-700 px-5 text-center font-medium text-white hover:bg-leaf-800">
              Log in to {PRODUCTS[k].name}
            </a>
          </li>
        ))}
      </ul>
    </LoginShell>
  );
}
