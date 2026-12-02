/** Azure connection on the Cloud page. The backend checks everything again; this only turns the form into a request
 *  and explains the reason codes in plain words. The client secret is never shown, kept or put in a URL. */
export type AzureConnection =
  | { connected: false; status?: undefined }
  | {
      connected: boolean; status: "pending" | "connected" | "rejected" | "error"; directory_id: string; client_id: string;
      subscription_ids: string[]; has_secret: boolean; reasons: string[]; last_checked_at: string | null;
    };

export const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const DOMAIN = /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

/** "id1, id2" -> list of subscription ids, or null if any is not a GUID or there are more than five. */
export function parseSubscriptions(text: string): string[] | null {
  const parts = [...new Set(text.split(/[\s,;]+/).filter(Boolean).map((p) => p.toLowerCase()))];
  return parts.length >= 1 && parts.length <= 5 && parts.every((p) => GUID.test(p)) ? parts : null;
}

/** The request body, or the notice code for a form that cannot be sent. An empty secret on an existing connection keeps the stored one. */
export function azureBody(form: FormData, existing: boolean): { body: Record<string, unknown> } | { error: string } {
  const directory = String(form.get("directory_id") ?? "").trim();
  const client = String(form.get("client_id") ?? "").trim();
  const secret = String(form.get("client_secret") ?? "").trim();
  const subs = parseSubscriptions(String(form.get("subscription_ids") ?? ""));
  if (!(GUID.test(directory) || DOMAIN.test(directory))) return { error: "az_bad_directory" };
  if (!GUID.test(client)) return { error: "az_bad_client" };
  if (!subs) return { error: "az_bad_subscriptions" };
  if (!secret && !existing) return { error: "az_no_secret" };
  if (secret.length > 400) return { error: "az_bad_secret" };
  return { body: { directory_id: directory, client_id: client.toLowerCase(), subscription_ids: subs, ...(secret ? { client_secret: secret } : {}) } };
}

/** Plain-language text for the short reason codes the backend stores for Azure. */
export function azureReasonText(code: string): string {
  if (code.startsWith("allows:")) return `A role of the app allows “${code.slice(7)}”, which is more than read-only access.`;
  if (code === "data_access") return "A role of the app can read data inside your resources (for example blobs or secrets). Only read-only management roles are allowed.";
  if (code.startsWith("azure_")) return `Azure refused or could not answer (${code.slice(6).replace(/[:_]/g, " ")}). Check the roles given to the app.`;
  if (code.startsWith("invalid_config")) return "One of the saved values is not valid. Check the directory, application and subscription ids.";
  const fixed: Record<string, string> = {
    no_assignment: "The app has no role on one of the subscriptions. Give it Reader and Security Reader there.",
    missing_reader: "The app needs the Reader or Security Reader role on every subscription.",
    too_many_assignments: "The app has too many role assignments to check. Remove the ones it does not need.",
    auth_failed: "Azure did not accept the sign-in. Check the directory id, the application id and the client secret (it may have expired).",
    auth_timeout: "Azure took too long to answer. Try again later.",
    auth_unreachable: "Azure could not be reached. Try again later.",
    timeout: "Azure took too long to answer. Try again later.",
    unreachable: "Azure could not be reached. Try again later.",
    throttled: "Azure asked us to slow down. Try again in a few minutes.",
    unreadable_config: "The saved connection could not be read. Enter the client secret again.",
    invalid_response: "Azure returned something we could not read.",
    invalid_subscription: "One of the subscription ids is not valid.",
  };
  return fixed[code] ?? "The check could not be completed.";
}

/** The commands a customer runs with the Azure CLI to give us read-only access. Shown on the page, never run by us. */
export function azureCliSteps(subscription: string): string[] {
  const sub = GUID.test(subscription) ? subscription : "<subscription-id>";
  return [
    'az ad app create --display-name "EsySecure Watch (read-only)"            # note the appId it prints',
    "az ad sp create --id <appId>",
    "az ad app credential reset --id <appId> --years 1                          # prints the client secret once",
    `az role assignment create --assignee <appId> --role "Reader" --scope /subscriptions/${sub}`,
    `az role assignment create --assignee <appId> --role "Security Reader" --scope /subscriptions/${sub}`,
    `az role assignment create --assignee <appId> --role "Cost Management Reader" --scope /subscriptions/${sub}`,
  ];
}
