import type { Metadata } from "next";
import "./globals.css";

// Every page depends on the signed-in user and on a per-request CSP nonce: never prerender.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: { default: "EsyIT Manage", template: "%s · EsyIT Manage" },
  description: "EsyIT Manage: tickets, approvals and reports for your IT team. EsySecure Watch: security checks for the same company.",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">{children}</body>
    </html>
  );
}
