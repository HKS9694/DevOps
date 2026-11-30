import { STATUS_LABEL } from "@/lib/labels";

const STYLE: Record<string, string> = {
  open: "bg-blue-100 text-blue-950 border-blue-300",
  waiting_approval: "bg-amber-100 text-amber-950 border-amber-400",
  escalated: "bg-violet-100 text-violet-950 border-violet-300",
  resolved: "bg-green-100 text-green-950 border-green-400",
};

export function StatusBadge({ status }: { status: string }) {
  return (
    <span className={`inline-block whitespace-nowrap rounded border px-2 py-0.5 text-sm font-medium ${STYLE[status] ?? "bg-slate-100 text-slate-900 border-slate-300"}`}>
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}
