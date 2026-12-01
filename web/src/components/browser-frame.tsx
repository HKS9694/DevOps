import type { StaticImageData } from "next/image";

/** A real product screen in a plain window frame. Plain <img>: next/image adds inline styles, which our CSP blocks. */
export function BrowserFrame({ shot, alt, className = "", eager = false }: { shot: StaticImageData; alt: string; className?: string; eager?: boolean }) {
  return (
    <div className={`overflow-hidden rounded-md border border-forest-950/15 bg-white shadow-2xl shadow-forest-950/25 ${className}`}>
      <div className="flex items-center gap-1.5 border-b border-mist-200 bg-mist-100 px-3 py-2" aria-hidden="true">
        <span className="size-2.5 rounded-full border border-slate-300 bg-white" />
        <span className="size-2.5 rounded-full border border-slate-300 bg-white" />
        <span className="size-2.5 rounded-full border border-slate-300 bg-white" />
      </div>
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={shot.src} width={shot.width} height={shot.height} alt={alt} loading={eager ? "eager" : "lazy"} decoding="async" className="block h-auto w-full" />
    </div>
  );
}
