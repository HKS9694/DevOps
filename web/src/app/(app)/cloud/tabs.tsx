import Link from "next/link";

export type CloudTab = "findings" | "cost" | "setup";

/** The tabs of the Cloud page, as links (works without scripts; the current one is marked for screen readers). */
export function CloudTabs({ tab, openCount }: { tab: CloudTab; openCount: number | null }) {
  const items: [CloudTab, string, string][] = [["findings", "Findings", "/cloud?tab=findings"], ["cost", "Cost", "/cloud?tab=cost"], ["setup", "Setup & configuration", "/cloud?tab=setup"]];
  return (
    <nav aria-label="Cloud sections" className="mt-6 flex gap-1 border-b border-slate-300">
      {items.map(([id, label, href]) => (
        <Link key={id} href={href} aria-current={tab === id ? "page" : undefined}
          className={`-mb-px inline-flex min-h-11 items-center gap-2 border-b-2 px-4 font-medium ${tab === id ? "border-slate-900 text-slate-900" : "border-transparent text-slate-700 hover:border-slate-400 hover:text-slate-900"}`}>
          {label}
          {id === "findings" && openCount !== null && <span className="rounded-full bg-slate-900 px-2 py-0.5 text-xs font-semibold text-white" aria-label={`${openCount} open`}>{openCount}</span>}
        </Link>
      ))}
    </nav>
  );
}
