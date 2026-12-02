import { NOTICE } from "@/lib/owner";

export function OwnerNotice({ code, here }: { code: string | undefined; here: string }) {
  if (!code || !NOTICE[code]) return null;
  return (
    <p role="status" className="mb-4 max-w-2xl rounded border border-slate-400 bg-white p-3">
      {NOTICE[code]}{" "}
      {code === "reauth" && <a className="font-medium underline" href={`/auth/login?reauth=1&returnTo=${encodeURIComponent(here)}`}>Sign in again</a>}
    </p>
  );
}

export function Pill({ children, tone = "plain" }: { children: React.ReactNode; tone?: "plain" | "ok" | "warn" | "bad" }) {
  const c = { plain: "bg-slate-100 text-slate-900 border-slate-300", ok: "bg-green-100 text-green-950 border-green-400", warn: "bg-amber-100 text-amber-950 border-amber-400", bad: "bg-red-100 text-red-950 border-red-400" }[tone];
  return <span className={`inline-block whitespace-nowrap rounded border px-2 py-0.5 text-sm font-medium ${c}`}>{children}</span>;
}

export const field = "min-h-11 w-full rounded border border-slate-500 bg-white px-2";
export const button = "min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100";

export function when(iso: string | null | undefined): string {
  return iso ? iso.slice(0, 16).replace("T", " ") + " UTC" : "-";
}
