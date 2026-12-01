import Link from "next/link";
import { CircuitPattern, Eyebrow, Wordmark } from "@/components/brand";

/** Shared frame of the login pages: a deep-green side panel (from the tablet size up) and the sign-in content beside it. */
export function LoginShell({ children, wide = false }: { children: React.ReactNode; wide?: boolean }) {
  return (
    <div className="grid min-h-screen md:grid-cols-[5fr_7fr]">
      <aside className="relative hidden overflow-hidden bg-forest-800 p-12 text-white md:flex md:flex-col md:justify-end">
        <CircuitPattern className="absolute inset-0 h-full w-full text-mint-400/15" />
        <div className="relative max-w-sm">
          <Eyebrow onDark>IT · Cloud · Security</Eyebrow>
          <p className="mt-4 font-display text-3xl font-bold leading-tight tracking-tight">Everyday IT help for your team. Security checks that say what to fix.</p>
          <p className="mt-4 text-mint-200">Two products from EsyShapes. Each has its own sign-in.</p>
        </div>
      </aside>
      <main id="main" className="flex flex-col justify-center px-6 py-12 md:px-16">
        <div className={wide ? "max-w-2xl" : "max-w-md"}>
          <Link href="/" className="mb-10 inline-block" aria-label="EsyShapes home"><Wordmark className="h-12 w-auto" priority /></Link>
          {children}
        </div>
      </main>
    </div>
  );
}
