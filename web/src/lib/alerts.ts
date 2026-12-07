/** Alert destinations: types, wording and the form-to-API mapping (pure, so it can be tested without a browser). */
export type FieldSpec = { name: string; label: string; secret: boolean; required: boolean; default: string; kind: "text" | "url" | "choice"; choices: string[]; help: string };
export type KindSpec = { key: string; label: string; group: "ticket" | "chat" | "webhook"; fields: FieldSpec[] };
export type Destination = {
  id: number; kind: string; kind_label: string; group: string; name: string; enabled: boolean; config: Record<string, string>;
  secrets_set: Record<string, boolean>; min_severity: string; modules: string[]; last_ok_at: string | null; last_error: string | null;
};
export type DestinationList = { destinations: Destination[]; kinds: KindSpec[]; modules: string[]; severities: string[]; max: number };
export type Delivery = {
  id: number; mode: string; status: string; attempts: number; reason: string | null; external_ref: string | null; finding_id: number | null;
  title: string | null; severity: string | null; created_at: string; sent_at: string | null;
};

export const MODULE_LABEL: Record<string, string> = {
  leaks: "Leaked passwords", cloud: "Cloud Watchdog", compliance: "Readiness", shadow_ai: "Shadow AI", keys: "API keys", backups: "Backups", agent_firewall: "AI agents",
};
export const SEVERITY_LABEL: Record<string, string> = { low: "Low and above (everything)", medium: "Medium and above", high: "High and above", critical: "Critical only" };
export const KIND_HINT: Record<string, string> = {
  ticket: "Creates one ticket for each finding.", chat: "Posts a short message in the channel.", webhook: "Sends a signed JSON message to your own address.",
};

/** Plain words for the short reason codes the backend records. */
export const REASON_TEXT: Record<string, string> = {
  auth_failed: "The tool refused our login. Check the user, token or password.",
  not_found: "The tool says that address or project does not exist.",
  bad_request: "The tool did not accept the message. Check the project, issue type or department.",
  rejected: "The tool answered in a way we could not use.",
  rate_limited: "The tool asked us to slow down. We try again by ourselves.",
  server_error: "The tool had a problem on its side. We try again by ourselves.",
  timeout: "The tool did not answer in time. We try again by ourselves.",
  unreachable: "We could not reach the tool.",
  blocked_host: "That address points to a private network, so we do not call it.",
  bad_address: "That address is not allowed. Use the public https address.",
  bad_secret: "The saved secret could not be read. Enter it again.",
  not_available: "This kind of destination is not switched on in this deployment yet.",
  finding_gone: "The finding no longer exists.",
  destination_gone: "The destination was removed.",
};
export const reasonText = (code: string | null) => (code ? REASON_TEXT[code] ?? "That did not work." : "");

export function ruleSummary(d: Pick<Destination, "modules" | "min_severity">): string {
  const mods = d.modules.map((m) => MODULE_LABEL[m] ?? m).join(", ") || "no area chosen";
  return `${mods} · ${SEVERITY_LABEL[d.min_severity] ?? d.min_severity}`;
}

type Form = { get(name: string): FormDataEntryValue | null; getAll(name: string): FormDataEntryValue[] };
const str = (v: FormDataEntryValue | null, max = 600) => (typeof v === "string" ? v.trim().slice(0, max) : "");

/** The API body for add or change. Fields are read as `cfg_<name>`; blank secrets are sent blank (the API keeps the saved one). */
export function destinationBody(form: Form, kinds: KindSpec[]) {
  const kind = str(form.get("kind"), 12);
  const spec = kinds.find((k) => k.key === kind);
  const config: Record<string, string> = {};
  for (const f of spec?.fields ?? []) config[f.name] = str(form.get(`cfg_${f.name}`));
  return {
    kind, name: str(form.get("name"), 80), config,
    min_severity: str(form.get("min_severity"), 8) || "high",
    modules: form.getAll("modules").map((m) => str(m, 24)).filter(Boolean).slice(0, 12),
    enabled: form.get("enabled") !== null,
  };
}
