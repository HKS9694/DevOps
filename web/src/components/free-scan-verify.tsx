"use client";
import { useState, useSyncExternalStore } from "react";

type Result = { breach_count: number; severity: string; guidance: string };
const LABEL: Record<string, string> = { none: "None found", low: "Low", medium: "Medium", high: "High" };

export function FreeScanVerify() {
  // The token lives in the URL fragment, so it is never sent to a server until the user clicks.
  const hash = useSyncExternalStore(
    (cb) => { window.addEventListener("hashchange", cb); return () => window.removeEventListener("hashchange", cb); },
    () => window.location.hash.slice(1),
    () => null,
  );
  const token = hash === null ? null : hash.length >= 20 ? hash : "";
  const [state, setState] = useState<{ kind: "idle" | "busy" | "done" | "error"; message?: string; result?: Result }>({ kind: "idle" });

  async function run() {
    if (!token) return;
    setState({ kind: "busy" });
    try {
      const res = await fetch("/api/free-scan/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }) });
      const j = (await res.json().catch(() => ({}))) as Partial<Result> & { message?: string };
      if (res.ok && typeof j.breach_count === "number" && j.severity && j.guidance) {
        history.replaceState(null, "", window.location.pathname);
        return setState({ kind: "done", result: { breach_count: j.breach_count, severity: j.severity, guidance: j.guidance } });
      }
      setState({ kind: "error", message: j.message ?? "Something went wrong. Please try again." });
    } catch {
      setState({ kind: "error", message: "Something went wrong. Please try again." });
    }
  }

  if (state.kind === "done" && state.result)
    return (
      <div role="status" className="mt-6 rounded border border-slate-300 bg-white p-4">
        <h2 className="text-lg font-semibold">Result: {LABEL[state.result.severity] ?? state.result.severity}</h2>
        <p className="mt-1">
          {state.result.breach_count === 0 ? "No known breach was found for this address." : `This address appears in ${state.result.breach_count} known breach${state.result.breach_count === 1 ? "" : "es"}.`}
        </p>
        <p className="mt-2">{state.result.guidance}</p>
        <p className="mt-3 text-sm text-slate-700">This is advisory readiness information, not a guarantee. We keep only the count and severity for 30 days, then delete them.</p>
      </div>
    );
  if (token === null) return <p className="mt-6">Loading…</p>;
  if (token === "")
    return <p role="alert" className="mt-6 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">This link is incomplete. Open the link from your email, or start again.</p>;
  return (
    <div className="mt-6">
      <p>Press the button to check this address once against a database of publicly reported breaches.</p>
      {state.kind === "error" && <p role="alert" className="mt-3 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{state.message}</p>}
      <button type="button" onClick={run} disabled={state.kind === "busy"} className="mt-4 min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700 disabled:opacity-60">
        {state.kind === "busy" ? "Checking…" : "Run the check"}
      </button>
    </div>
  );
}
