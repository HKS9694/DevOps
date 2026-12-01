import type { Metadata } from "next";
import { EnquiryForm } from "@/components/enquiry-form";
import { PageHead } from "@/components/site-ui";
import { CONTACT_KINDS } from "@/content/site";

export const metadata: Metadata = { title: "Contact us", description: "Request a demo, ask for support, or tell us about a project." };

async function consentText(): Promise<string | null> {
  const base = (process.env.BACKEND_URL ?? "").replace(/\/$/, "");
  if (!base) return null;
  try {
    const r = await fetch(`${base}/public/enquiry/consent`, { cache: "no-store", redirect: "error", signal: AbortSignal.timeout(5_000) });
    if (!r.ok) return null;
    const j = (await r.json()) as { text?: unknown };
    return typeof j.text === "string" ? j.text : null;
  } catch {
    return null;
  }
}

export default async function ContactPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  // only values the form knows are used to pre-select anything
  const kind = CONTACT_KINDS.some((k) => k.value === one(sp.kind)) ? one(sp.kind) : "demo";
  const product = ["esyit_manage", "esysecure_watch"].includes(one(sp.product)) ? one(sp.product) : "";
  const text = await consentText();
  const email = process.env.SITE_CONTACT_EMAIL ?? "";
  return (
    <main id="main" className="mx-auto max-w-6xl px-4">
      <PageHead title="Contact us" lead="Request a demo, ask for support, or tell us about a project. We reply to every message." />
      {text ? (
        <EnquiryForm consentText={text} initialKind={kind} initialProduct={product} />
      ) : (
        <p role="status" className="max-w-xl rounded border border-slate-300 bg-white p-4">
          The contact form is not available right now. {email ? <>Please email us at <a href={`mailto:${email}`} className="underline">{email}</a>.</> : "Please try again later."}
        </p>
      )}
      <p className="mb-12 mt-8 max-w-xl text-sm text-slate-700">Already a customer? Raise a ticket inside EsyIT Manage so it goes straight to your team&apos;s queue.</p>
    </main>
  );
}
