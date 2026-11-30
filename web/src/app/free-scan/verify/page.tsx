import type { Metadata } from "next";
import { FreeScanVerify } from "@/components/free-scan-verify";

export const metadata: Metadata = { title: "Confirm your breach check" };

export default function VerifyPage() {
  return (
    <main id="main" className="mx-auto max-w-xl px-4 py-12">
      <h1 className="text-2xl font-semibold">Confirm your breach check</h1>
      <FreeScanVerify />
    </main>
  );
}
