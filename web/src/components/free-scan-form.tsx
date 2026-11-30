"use client";
import { useState } from "react";

export function FreeScanForm({ consentText }: { consentText: string }) {
  const [state, setState] = useState<{ kind: "idle" | "busy" | "sent" | "error"; message?: string }>({ kind: "idle" });

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setState({ kind: "busy" });
    try {
      const res = await fetch("/api/free-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: String(f.get("email") ?? ""), consent: f.get("consent") === "yes" }),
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
        If that address can receive email, a confirmation link is on its way. It works once and expires in 30 minutes. Nothing is checked until you open it.
      </p>
    );
  return (
    <form onSubmit={submit} className="mt-6 space-y-4">
      <div>
        <label htmlFor="email" className="block text-sm font-medium">Your work email address</label>
        <input id="email" name="email" type="email" required maxLength={254} autoComplete="email" className="mt-1 min-h-11 w-full rounded border border-slate-500 px-3" />
      </div>
      <p className="flex items-start gap-2">
        <input id="consent" name="consent" type="checkbox" value="yes" required className="mt-1 size-5" />
        <label htmlFor="consent">{consentText}</label>
      </p>
      {state.kind === "error" && <p role="alert" className="rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{state.message}</p>}
      <button type="submit" disabled={state.kind === "busy"} className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700 disabled:opacity-60">
        {state.kind === "busy" ? "Sending…" : "Email me a confirmation link"}
      </button>
    </form>
  );
}
