import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { LoginPanel, loginMessage } from "@/components/login-panel";
import { esyitEnabled } from "@/lib/features";
import { PRODUCTS, landingFor, productBySlug } from "@/lib/product";
import { safeReturnTo } from "@/lib/safe-redirect";

export async function generateMetadata({ params }: { params: Promise<{ product: string }> }): Promise<Metadata> {
  const p = productBySlug((await params).product);
  return { title: p ? `Log in to ${PRODUCTS[p].name}` : "Log in", robots: { index: false, follow: false } };
}

export default async function ProductLoginPage({ params, searchParams }: { params: Promise<{ product: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const product = productBySlug((await params).product);
  if (!product || (product === "esyit" && !esyitEnabled())) notFound();
  const sp = await searchParams;
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);
  const returnTo = one(sp.returnTo) ? safeReturnTo(one(sp.returnTo), "/") : null;
  return <LoginPanel product={product} landing={landingFor(product, returnTo)} error={loginMessage(one(sp.error))} signedOut={one(sp.signedout) === "1"} />;
}
