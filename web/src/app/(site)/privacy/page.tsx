import type { Metadata } from "next";
import { PageHead } from "@/components/site-ui";

export const metadata: Metadata = { title: "Privacy" };

export default function PrivacyPage() {
  return (
    <main id="main" className="mx-auto max-w-3xl px-4">
      <PageHead title="Privacy" />
      <p role="note" className="rounded border border-amber-300 bg-amber-50 p-4 text-amber-950">
        <strong>Placeholder, pending legal review.</strong> This page describes what our software does today. It is not yet a reviewed privacy notice and must be replaced with wording approved by a lawyer before it is relied on.
      </p>
      <div className="mt-8 space-y-6 text-slate-800">
        <section><h2 className="text-xl font-semibold">The contact form</h2>
          <p className="mt-2">If you send us a message we store your name, email address, company (if given), the type of enquiry and your message, so that we can reply. Passwords and similar secrets that appear in a message are removed before it is saved. We keep a hash of your network address, not the address itself, to limit abuse. Enquiries are deleted after a year.</p></section>
        <section><h2 className="text-xl font-semibold">The free breach check</h2>
          <p className="mt-2">The free check asks for one work email address and sends a link to it. The address is used only to run that one check and is removed when the link expires. You see a count and a severity band, never the leaked data.</p></section>
        <section><h2 className="text-xl font-semibold">Our products</h2>
          <p className="mt-2">When a company uses EsyIT Manage or EsySecure Watch, the company decides what is connected and who can see it. We store the minimum each module needs, never passwords or secret values, and keep a record of changes. Details are given to customers when they sign up.</p></section>
        <section><h2 className="text-xl font-semibold">Cookies</h2>
          <p className="mt-2">This website sets a cookie only when you sign in to a product, to keep you signed in. It does not use advertising or analytics cookies.</p></section>
        <section><h2 className="text-xl font-semibold">Questions</h2>
          <p className="mt-2">Use the contact page to ask about your data.</p></section>
      </div>
    </main>
  );
}
