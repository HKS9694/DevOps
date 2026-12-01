import type { Metadata } from "next";
import { PageHead } from "@/components/site-ui";

export const metadata: Metadata = { title: "Terms" };

export default function TermsPage() {
  return (
    <main id="main" className="mx-auto max-w-3xl px-4">
      <PageHead title="Terms" />
      <p role="note" className="rounded border border-amber-300 bg-amber-50 p-4 text-amber-950">
        <strong>Placeholder, pending legal review.</strong> Terms of use for this website and our products have not been written yet. They must be prepared and approved by a lawyer before customers rely on them.
      </p>
      <p className="mt-6 text-slate-800">Until then, please note how we describe our products: the results are advisory information from automated checks. They are not a guarantee, an audit or a certification, and the readiness checklist is not legal advice.</p>
    </main>
  );
}
