import type { Metadata } from "next";
import "./globals.css";

// Every page depends on the signed-in user and on a per-request CSP nonce: never prerender.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: { default: "Esy Shapes", template: "%s · Esy Shapes" },
  description: "Esy Shapes builds EsyIT Manage, an IT helpdesk for small and mid-sized companies, and EsySecure Watch, security checks that explain themselves.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">{children}</body>
    </html>
  );
}
