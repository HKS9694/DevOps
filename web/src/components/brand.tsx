import full from "@/assets/brand/logo-full.png";
import mark from "@/assets/brand/logo-mark.png";

/** The EsyShapes logo with its tagline. Replace src/assets/brand/logo-full.png (same name) when the original artwork arrives. */
export function Wordmark({ className = "h-10 w-auto", priority = false }: { className?: string; priority?: boolean }) {
  // A plain <img>: next/image adds inline style attributes, which our Content-Security-Policy (no 'unsafe-inline' for styles) blocks.
  // eslint-disable-next-line @next/next/no-img-element
  return <img src={full.src} width={full.width} height={full.height} alt="EsyShapes" className={className} fetchPriority={priority ? "high" : "auto"} decoding="async" />;
}

/** The shield mark alone, for tight spaces (app header, favicons). */
export function Mark({ className = "h-9 w-auto" }: { className?: string }) {
  // eslint-disable-next-line @next/next/no-img-element
  return <img src={mark.src} width={mark.width} height={mark.height} alt="EsyShapes" className={className} decoding="async" />;
}

/** The small letter-spaced label the logo's tagline uses ("IT · CLOUD · SECURITY"), reused above headings. */
export function Eyebrow({ children, onDark = false }: { children: React.ReactNode; onDark?: boolean }) {
  return <p className={`text-xs font-medium uppercase tracking-[0.22em] ${onDark ? "text-mint-400" : "text-leaf-700"}`}>{children}</p>;
}

/** Faint circuit lines and nodes, echoing the logo's cloud and circuit. Decorative only. */
export function CircuitPattern({ className = "" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 400 300" fill="none" aria-hidden="true" focusable="false">
      <g stroke="currentColor" strokeWidth="1.5" strokeLinecap="round">
        <path d="M0 60 H90 L120 90 H210" /><path d="M0 150 H60 L90 120 H150 L180 150 H300" /><path d="M120 300 V230 L150 200 H260 L290 170 H400" />
        <path d="M230 0 V50 L260 80 H400" /><path d="M0 240 H80 L110 270 H190" /><path d="M330 300 V250 L360 220 H400" />
      </g>
      <g fill="currentColor">
        <circle cx="210" cy="90" r="4" /><circle cx="300" cy="150" r="4" /><circle cx="400" cy="170" r="4" /><circle cx="400" cy="80" r="4" />
        <circle cx="190" cy="270" r="4" /><circle cx="90" cy="120" r="3" /><circle cx="90" cy="60" r="3" />
      </g>
    </svg>
  );
}
