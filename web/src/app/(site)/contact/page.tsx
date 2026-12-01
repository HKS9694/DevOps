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
      <PageHead eyebrow="Contact" title="Tell us what you need" lead="Request a demo, ask for support, or describe a project. We reply to every message." />
      <div className="grid gap-12 pb-4 lg:grid-cols-[1.3fr_1fr]">
        <div>
          {text ? (
            <EnquiryForm consentText={text} initialKind={kind} initialProduct={product} />
          ) : (
            <p role="status" className="mt-6 max-w-xl rounded border border-mist-200 bg-white p-4">
              The contact form is not available right now. {email ? <>Please email us at <a href={`mailto:${email}`} className="underline">{email}</a>.</> : "Please try again later."}
            </p>
          )}
        </div>
        <aside className="self-start border-l-4 border-leaf-600 bg-white p-6 lg:mt-6" aria-label="What happens next">
          <h2 className="text-lg font-bold">What happens next</h2>
          <ol className="mt-3 list-decimal space-y-2 pl-5 leading-relaxed text-slate-800">
            <li>We read your message and reply to the email address you give.</li>
            <li>For a demo, we ask a few questions about your company first, so the demo shows what matters to you.</li>
            <li>For a project, we agree the scope and the cost before any work starts.</li>
          </ol>
          <p className="mt-5 text-sm text-slate-700">Already a customer? Raise a ticket inside EsyIT Manage, so it goes straight to your team&apos;s queue.</p>
          {email && <p className="mt-3 text-sm text-slate-700">You can also write to <a href={`mailto:${email}`} className="underline">{email}</a>.</p>}
        </aside>
      </div>
    </main>
  );
}
