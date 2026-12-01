/** The Esy Shapes mark: three simple shapes. A placeholder wordmark until the company has its own logo. Inline SVG, so no external file. */
export function Logo({ className = "h-8 w-8" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} role="img" aria-label="Esy Shapes logo" fill="none">
      <circle cx="9" cy="9" r="6" className="fill-blue-700" />
      <rect x="17" y="3" width="12" height="12" rx="2" className="fill-slate-800" />
      <path d="M16 29 L4 29 L10 18 Z" className="fill-sky-500" transform="translate(6 -2)" />
    </svg>
  );
}
