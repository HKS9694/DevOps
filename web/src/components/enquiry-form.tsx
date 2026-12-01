"use client";
import { useState } from "react";
import { CONTACT_KINDS } from "@/content/site";

type State = { kind: "idle" | "busy" | "sent" | "error"; message?: string };
const PRODUCT_OPTIONS = [["", "Not sure / both"], ["esyit_manage", "EsyIT Manage"], ["esysecure_watch", "EsySecure Watch"]] as const;

export function EnquiryForm({ consentText, initialKind, initialProduct }: { consentText: string; initialKind: string; initialProduct: string }) {
  const [state, setState] = useState<State>({ kind: "idle" });

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setState({ kind: "busy" });
    try {
      const res = await fetch("/api/enquiry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: String(f.get("kind") ?? ""), product: String(f.get("product") ?? ""), name: String(f.get("name") ?? ""), email: String(f.get("email") ?? ""),
          company: String(f.get("company") ?? ""), message: String(f.get("message") ?? ""), consent: f.get("consent") === "yes", website: String(f.get("website") ?? ""),
        }),
      });
      if (res.status === 202) return setState({ kind: "sent" });
      const j = (await res.json().catch(() => ({}))) as { message?: string };
      setState({ kind: "error", message: j.message ?? "Something went wrong. Please try again." });
    } catch {
      setState({ kind: "error", message: "Something went wrong. Please try again." });
    }
  }

  if (state.kind === "sent")
    return (
      <p role="status" className="mt-6 rounded border border-green-400 bg-green-50 p-4 text-green-950">
        Thank you. We have your message and will reply to the email address you gave. Please do not send passwords or other secrets by email.
      </p>
    );
  const input = "mt-1 min-h-11 w-full rounded border border-slate-500 px-3";
  return (
    <form onSubmit={submit} className="mt-6 max-w-xl space-y-4">
      <div>
        <label htmlFor="kind" className="block text-sm font-medium">What is this about?</label>
        <select id="kind" name="kind" defaultValue={initialKind} className={`${input} bg-white`}>
          {CONTACT_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
        </select>
      </div>
      <div>
        <label htmlFor="product" className="block text-sm font-medium">Which product?</label>
        <select id="product" name="product" defaultValue={initialProduct} className={`${input} bg-white`}>
          {PRODUCT_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>
      <div>
        <label htmlFor="name" className="block text-sm font-medium">Your name</label>
        <input id="name" name="name" required maxLength={100} autoComplete="name" className={input} />
      </div>
      <div>
        <label htmlFor="email" className="block text-sm font-medium">Your email address</label>
        <input id="email" name="email" type="email" required maxLength={254} autoComplete="email" className={input} />
      </div>
      <div>
        <label htmlFor="company" className="block text-sm font-medium">Company (optional)</label>
        <input id="company" name="company" maxLength={120} autoComplete="organization" className={input} />
      </div>
      <div>
        <label htmlFor="message" className="block text-sm font-medium">How can we help?</label>
        <textarea id="message" name="message" required minLength={10} maxLength={2000} rows={6} className={input} />
        <p className="mt-1 text-sm text-slate-700">10 to 2000 characters. Please do not include passwords or other secrets.</p>
      </div>
      {/* A trap for simple bots: invisible to people (and to assistive technology), filled in by scripts. */}
      <div className="absolute -left-[9999px] h-0 w-0 overflow-hidden" aria-hidden="true">
        <label htmlFor="website">Leave this empty</label>
        <input id="website" name="website" tabIndex={-1} autoComplete="off" />
      </div>
      <p className="flex items-start gap-2">
        <input id="consent" name="consent" type="checkbox" value="yes" required className="mt-1 size-5" />
        <label htmlFor="consent">{consentText}</label>
      </p>
      {state.kind === "error" && <p role="alert" className="rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{state.message}</p>}
      <button type="submit" disabled={state.kind === "busy"} className="min-h-11 rounded bg-blue-800 px-6 font-medium text-white hover:bg-blue-900 disabled:opacity-60">
        {state.kind === "busy" ? "Sending…" : "Send message"}
      </button>
    </form>
  );
}
