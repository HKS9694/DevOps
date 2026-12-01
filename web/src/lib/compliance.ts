export type FrameworkInfo = {
  id: string; name: string; region: string; version: string; review_needed: boolean; refs_unverified: boolean;
  parameters: Record<string, string | number | null>;
  score?: { percent: number; answered: number; unanswered: number; applicable: number; not_applicable: number };
};
export type Pack = { id: string; version: string; effective: string; disclaimer: string; frameworks: FrameworkInfo[]; domains: { id: string; title: string }[] };
export type Profile = { frameworks: string[]; home_region: string };
export type AssessmentSummary = { id: number; pack_version: string; frameworks: string[]; status: "open" | "archived"; created_at: string; updated_at: string; overall_percent: number };
export type EvidenceItem = { id: number; control_id: string; name: string; type: string; size_bytes: number; uploaded_by: string; uploaded_at: string };
export type Control = {
  id: string; title: string; question: string; why: string; how: string; weight: number; evidence_hint: string;
  auto_source: string | null; review_needed: boolean; needs_review: boolean;
  frameworks: { id: string; ref: string }[];
  answer: { value: "yes" | "partly" | "no" | "na"; notes: string; source: "manual" | "auto"; source_detail: string; updated_by: string; updated_at: string } | null;
  evidence: EvidenceItem[];
};
export type Gap = { control_id: string; title: string; weight: number; state: "no" | "partly" | "unanswered"; frameworks: string[]; how: string };
export type AssessmentDetail = AssessmentSummary & {
  disclaimer: string; outdated: boolean;
  frameworks_info: (FrameworkInfo & { score: NonNullable<FrameworkInfo["score"]> })[];
  overall: NonNullable<FrameworkInfo["score"]>;
  domains: { id: string; title: string; score: NonNullable<FrameworkInfo["score"]>; controls: Control[] }[];
  gaps: Gap[];
};
export type Suggestion = { control_id: string; source: string; suggested: "yes" | "partly" | "no" | null; detail: string; available: boolean; reason: string | null };

export const ANSWER_LABEL: Record<string, string> = { yes: "Yes", partly: "Partly", no: "No", na: "Not applicable" };
export const ANSWERS = ["yes", "partly", "no", "na"] as const;
export const GAP_LABEL: Record<string, string> = { no: "No", partly: "Partly", unanswered: "Not answered" };
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
export const CONTROL_ID = /^[a-z][a-z0-9_-]{1,40}$/;

/** Only a framework id the assessment really has; anything else in the URL is ignored. */
export function cleanFramework(value: string | string[] | undefined, known: string[]): string {
  const v = (Array.isArray(value) ? value[0] : value) ?? "";
  return known.includes(v) ? v : "";
}

/** "partly" in the UI wording for a checkbox list: unknown values dropped, order kept, no duplicates. */
export function pickFrameworks(values: FormDataEntryValue[], known: string[]): string[] {
  return [...new Set(values.map(String))].filter((v) => known.includes(v));
}

export function formatBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function suggestionText(s: Suggestion): string {
  if (s.available && s.suggested) return `Suggested: ${ANSWER_LABEL[s.suggested]}. ${s.detail}`;
  const why: Record<string, string> = {
    no_accounts: "No accounts were reported by your identity provider.",
    cloud_watchdog_not_ready: "Connect and scan your AWS account in Cloud Watchdog first.",
  };
  return `No suggestion available. ${why[s.reason ?? ""] ?? "Your identity provider could not be checked right now."}`;
}
