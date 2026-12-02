import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ApiError } from "@/lib/backend";
import { getMe } from "@/lib/me";
import { consoleSlug, href } from "@/lib/owner";

export const metadata: Metadata = { title: { default: "Owner console", template: "%s · Owner console" }, robots: { index: false, follow: false } };

/** Every page here answers as "not found" unless the caller is the platform owner, so the console's existence is not confirmed to anyone else. */
export default async function OwnerLayout({ children }: { children: React.ReactNode }) {
  const slug = consoleSlug(process.env.OWNER_CONSOLE_PATH);
  if (!slug) notFound();
  let me: Awaited<ReturnType<typeof getMe>>;
  try {
    me = await getMe();
  } catch (e) {
    if (e instanceof ApiError && (e.status === 403 || e.status === 401)) notFound();
    throw e;
  }
  if ((me as { kind: string }).kind !== "owner") notFound();
  const who = me as unknown as { email: string; name?: string };
  const links = [["", "Overview"], ["/companies", "Companies"], ["/new", "Onboard a company"], ["/enquiries", "Enquiries"], ["/audit", "Audit"]] as const;
  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-white focus:px-4 focus:py-2">Skip to main content</a>
      <header className="border-b border-slate-300 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2">
          <nav aria-label="Owner console" className="flex flex-wrap gap-x-4">
            {links.map(([sub, label]) => (
              <a key={sub} href={href(slug, sub)} className="inline-flex min-h-11 items-center font-medium underline-offset-4 hover:underline">{label}</a>
            ))}
          </nav>
          <div className="ml-auto flex flex-wrap items-center gap-3 text-sm">
            <span>{who.name || who.email} <span className="text-slate-700">(owner)</span></span>
            <form action="/auth/logout" method="post"><button type="submit" className="min-h-11 rounded border border-slate-600 px-3 font-medium hover:bg-slate-100">Sign out</button></form>
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="mx-auto max-w-6xl px-4 py-6">{children}</main>
    </>
  );
}
