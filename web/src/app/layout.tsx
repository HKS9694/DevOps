import type { Metadata } from "next";
import localFont from "next/font/local";
import "./globals.css";

// Self-hosted (SIL Open Font License, see src/app/fonts): no request leaves our own origin, so the strict CSP stays as it is.
const plex = localFont({
  src: [
    { path: "./fonts/ibm-plex-sans-latin-400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/ibm-plex-sans-latin-500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/ibm-plex-sans-latin-600-normal.woff2", weight: "600", style: "normal" },
  ],
  variable: "--font-plex", display: "swap",
});
const grotesk = localFont({
  src: [
    { path: "./fonts/space-grotesk-latin-500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/space-grotesk-latin-700-normal.woff2", weight: "700", style: "normal" },
  ],
  variable: "--font-grotesk", display: "swap",
});

// Every page depends on the signed-in user and on a per-request CSP nonce: never prerender.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: { default: "EsyShapes", template: "%s · EsyShapes" },
  description: "EsyShapes builds EsyIT Manage, an IT helpdesk for small and mid-sized companies, and EsySecure Watch, security checks that explain themselves.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${plex.variable} ${grotesk.variable}`}>
      <body className="min-h-screen bg-mist-50 font-sans text-slate-900 antialiased">{children}</body>
    </html>
  );
}
