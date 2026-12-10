import { ACTION_LABEL } from "./labels";

export type Pending = {
  id: number; action_type: string; ticket_id: number | null; ticket_text: string; requester_name: string;
  target_name: string; group_name: string | null; expires_at: string; reason?: string | null; revoke_sessions?: boolean; key_label?: string | null; key_name?: string | null; resource_name?: string | null; agent_name?: string | null; tool?: string | null; risk?: string | null; summary?: string | null;
};

/** One plain sentence describing what the approver is being asked to allow. */
export function describeRequest(p: Pending): string {
  const group = p.group_name ?? "the group";
  switch (p.action_type) {
    case "password_reset":
      if (p.reason === "leak_alert")
        return `A leaked-password alert suggests a password reset for ${p.target_name}. Approving sends them to the self-service reset page; no password is shared.${p.revoke_sessions ? " They will also be signed out of all their sessions." : ""}`;
      return `${p.requester_name} asks for a password reset. Approving sends them to the self-service reset page; no password is shared.`;
    case "add_to_group":
      return `${p.requester_name} asks to add ${p.target_name} to the group ${group}.`;
    case "remove_from_group":
      return `${p.requester_name} asks to remove ${p.target_name} from the group ${group}.`;
    case "disable_account":
      return `${p.requester_name} asks to disable the account of ${p.target_name}. They will not be able to sign in until it is enabled again.`;
    case "enable_account":
      return `${p.requester_name} asks to enable the account of ${p.target_name} again.`;
    case "agent_action":
      return `The AI agent ${p.agent_name ?? "an agent"} wants to run the tool ${p.tool ?? "(unknown)"} (${p.risk ?? "unknown"} risk)${p.summary ? `: ${p.summary}` : ""}. Approving lets it do this one action once. The firewall does not run it for the agent.`;
    case "restore_test":
      return `${p.requester_name} asks to run a test restore of ${p.resource_name ?? "a database"}. It creates a temporary database in the separate sandbox account, which costs a little, and deletes it afterwards. Your production account is not touched.`;
    case "disable_key":
      return `${p.requester_name} asks to disable the key ${p.key_label ?? ""}${p.key_name ? ` (${p.key_name})` : ""}, which belongs to ${p.target_name}. Approving does not change anything by itself: your IT admin gets the exact steps to do it.`;
    default:
      return `${p.requester_name} asks for an IT change (${ACTION_LABEL[p.action_type] ?? p.action_type}).`;
  }
}

/** Actions that are hard to undo ask for an explicit extra confirmation before approving. */
export function needsConfirmation(actionType: string): boolean {
  return actionType === "disable_account";
}
