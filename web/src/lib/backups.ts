export type BackupCheck = { code: string; severity: string; title: string; why: string; fix: string };
export type BackupResource = {
  id: number; type: string; name: string; region: string; size_gb: number; critical: boolean; critical_override: boolean | null; covered: boolean;
  last_ok: string | null; immutable: boolean; cross_region: boolean; measured_restore_seconds: number | null; checks: BackupCheck[];
};
export type BackupSummary = {
  readiness: { critical_total: number; critical_ok: number; percent: number | null; freshness_hours: number;
    recovery: { seconds: number | null; longest: string | null; basis: string } };
  last_scan: { status: string; reason: string | null; finished_at: string | null } | null; gaps: number;
};

export const TYPE_TEXT: Record<string, string> = { rds: "Database (RDS)", dynamodb: "DynamoDB table", efs: "File system (EFS)", ebs: "Disk (EBS)", s3: "Bucket (S3)" };
export const CHECK_TEXT: Record<string, string> = {
  not_backed_up: "Not backed up", stale: "Backup too old", failed: "Backup failed", not_immutable: "Can be deleted", no_copy: "No copy in another region",
};
export const SEVERITY_STYLE: Record<string, string> = {
  critical: "bg-red-200 text-red-950 border-red-400", high: "bg-red-100 text-red-950 border-red-300",
  medium: "bg-amber-100 text-amber-950 border-amber-400", low: "bg-slate-100 text-slate-900 border-slate-300",
};

export function cleanBackupFilters(sp: Record<string, string | string[] | undefined>) {
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
  const type = one(sp.type);
  return { type: Object.keys(TYPE_TEXT).includes(type) ? type : "", gaps: one(sp.gaps) === "1", page: Math.min(Math.max(parseInt(one(sp.page), 10) || 1, 1), 10_000) };
}

export function parseHours(value: FormDataEntryValue | null): number | null {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 168 ? n : null;
}

/** "about 6.5 hours" / "about 25 minutes". Always an estimate unless the basis says it was measured. */
export function recoveryText(seconds: number | null): string {
  if (seconds === null) return "not available yet";
  const h = seconds / 3600;
  return h >= 1 ? `about ${h.toFixed(1)} hours` : `about ${Math.max(1, Math.round(seconds / 60))} minutes`;
}

export function backupNotice(status: number): string {
  return status === 403 || status === 404 ? "forbidden" : status === 429 ? "too_soon" : status === 422 ? "invalid" : "failed";
}
