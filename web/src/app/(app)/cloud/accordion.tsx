/** A section that folds away like a dropdown: heading, a one-line summary, and a chevron. Native <details>, so it works from the keyboard and without scripts. */
export function Panel({ id, title, summary, open, children }: { id: string; title: string; summary: string; open: boolean; children: React.ReactNode }) {
  return (
    <details id={id} open={open} className="group scroll-mt-4 rounded border border-slate-300 bg-white">
      <summary className="flex min-h-14 cursor-pointer list-none items-center gap-3 px-5 py-3 hover:bg-slate-50 [&::-webkit-details-marker]:hidden">
        <h2 className="shrink-0 text-xl font-semibold">{title}</h2>
        <span className="min-w-0 flex-1 truncate text-sm text-slate-700">{summary}</span>
        <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2" className="size-5 shrink-0 transition-transform group-open:rotate-180" aria-hidden="true"><path d="M5 8l5 5 5-5" strokeLinecap="round" strokeLinejoin="round" /></svg>
      </summary>
      <div className="border-t border-slate-200 bg-slate-50 p-5">{children}</div>
    </details>
  );
}
