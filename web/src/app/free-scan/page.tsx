import type { Metadata } from "next";
import { FreeScanForm } from "@/components/free-scan-form";

export const metadata: Metadata = { title: "Free breach check" };

async function consentText(): Promise<string | null> {
  const base = (process.env.BACKEND_URL ?? "").replace(/\/$/, "");
  if (!base) return null;
  try {
    const r = await fetch(`${base}/public/free-scan/consent`, { cache: "no-store", redirect: "error", signal: AbortSignal.timeout(5_000) });
    if (!r.ok) return null;
    const j = (await r.json()) as { text?: unknown };
    return typeof j.text === "string" ? j.text : null;
  } catch {
    return null;
  }
}

export default async function FreeScanPage() {
  const text = await consentText();
  return (
    <main id="main" className="mx-auto max-w-xl px-4 py-12">
      <h1 className="text-2xl font-semibold">Free work-email breach check</h1>
      <p className="mt-1 text-sm text-slate-700">A free check from EsySecure Watch.</p>
      <p className="mt-2 text-slate-800">
        See whether your work email address appears in publicly reported data breaches. We email you a one-time link to prove the address is yours; only then is it checked.
        You will see a count and a severity band, never the leaked data. This is advisory information, not a guarantee.
      </p>
      {text ? <FreeScanForm consentText={text} /> : <p role="status" className="mt-6 rounded border border-slate-300 bg-white p-4">This check is not available right now. Please try again later.</p>}
    </main>
  );
}
