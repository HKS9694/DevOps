"""Bot behaviour shared by every chat platform. No Slack or Teams specifics live here."""
import logging
from collections.abc import Callable

from it_bot_core.backend import Backend
from it_bot_core.errors import (
    BackendError,
    BackendUnavailable,
    GatewayError,
    WorkspaceNotRegistered,
)
from it_bot_core.gateway import ChatGateway
from it_bot_core.message import B, L, Message, MessageRef, T, msg
from it_bot_core.redact import redact

log = logging.getLogger("bot")

NOT_REGISTERED = ("I couldn't match your chat account to an IT account for your company. "
                  "Please contact your IT admin.")
TRY_LATER = "I couldn't reach the IT system just now. Please try again in a few minutes."
CANT_VERIFY = "I couldn't verify your identity. Please try again or contact your IT admin."
PASSWORD_WARNING = "Never share passwords or tokens in chat."
EMPTY_TEXT = "Tell me what you need help with, for example: I can't print."
NOT_ALLOWED = "You're not allowed to decide this request."


class Bot:
    def __init__(self, backend: Backend, gateway_for: Callable[[str], ChatGateway]):
        self.backend = backend
        self.gateway_for = gateway_for  # workspace -> gateway; raises WorkspaceNotRegistered

    # ---- employee -> ticket
    def handle_text(self, workspace: str, user_id: str, text: str) -> str:
        """Returns the reply to show the requester."""
        text = text.strip()
        if not text:
            return EMPTY_TEXT
        try:
            email = self.gateway_for(workspace).user_email(user_id)
        except WorkspaceNotRegistered:
            return NOT_REGISTERED
        except GatewayError:
            return CANT_VERIFY
        if not email:
            return CANT_VERIFY
        try:
            t = self.backend.create_ticket(workspace, email, user_id, redact(text))
        except BackendError as e:
            return NOT_REGISTERED if e.status == 403 else TRY_LATER
        except BackendUnavailable:
            return TRY_LATER
        return ticket_reply(t)

    # ---- approver buttons
    def handle_decision(self, workspace: str, user_id: str, action_id: int, approve: bool,
                        ref: MessageRef) -> str:
        """Returns a short outcome label. Never trusts who the message was meant for: the
        clicker's own verified email goes to the backend, which decides."""
        try:
            gw = self.gateway_for(workspace)
            email = gw.user_email(user_id)
        except (WorkspaceNotRegistered, GatewayError):
            return "unverified"
        if not email:
            return "unverified"
        try:
            res = self.backend.decide(workspace, email, user_id, action_id, approve)
        except BackendError as e:
            if e.status in (403, 404):
                self._try(gw.ephemeral, ref.channel, user_id, NOT_ALLOWED)
                return "forbidden"
            if e.status in (409, 410):
                label = "expired" if e.status == 410 else "already decided"
                self._try(gw.update, ref, msg(f"This request is {label}."))
                return label
            self._try(gw.ephemeral, ref.channel, user_id, TRY_LATER)
            return "error"
        except BackendUnavailable:
            self._try(gw.ephemeral, ref.channel, user_id, TRY_LATER)
            return "unavailable"
        verdict = {"done": "Approved", "rejected": "Rejected",
                   "failed": "Approved (the change could not be completed; escalated to IT)"
                   }.get(res["status"], res["status"])
        self._try(gw.update, ref, Message((B(verdict), T(" by you."))))
        return res["status"]

    @staticmethod
    def _try(fn, *a):
        try:
            fn(*a)
        except GatewayError:
            log.warning("chat call failed")

    # ---- backend -> chat
    def deliver_notifications(self) -> int:
        """Polls the outbox and posts each message. Returns how many were delivered."""
        try:
            items = self.backend.notifications()
        except (BackendError, BackendUnavailable):
            return 0
        delivered = 0
        for n in items:
            ok = False
            try:
                gw = self.gateway_for(n["workspace"])
                target = gw.user_ref_by_email(n["recipient_email"])
                if target:
                    gw.send(target, render_notification(n))
                    ok = True
            except (WorkspaceNotRegistered, GatewayError):
                ok = False
            try:
                self.backend.ack(n["id"], n["workspace"], ok)
            except (BackendError, BackendUnavailable):
                log.warning("could not ack notification")
                continue
            delivered += ok
        return delivered


def ticket_reply(t: dict) -> str:
    head = f"Ticket #{t['id']} ({t['category'].replace('_', ' ')}): "
    if t["status"] == "waiting_approval":
        return head + ("I've asked your manager to approve a password reset. I'll message "
                       f"you when it's decided. {PASSWORD_WARNING}")
    if t["status"] == "escalated":
        return head + "I've passed this to a human on the IT team."
    return head + "logged. The IT team will follow up."


def render_notification(n: dict) -> Message:
    kind = n.get("action_type") or "password_reset"
    tid = n["ticket_id"]
    who = n.get("target_name") or "the user"
    group = n.get("group_name") or "the group"
    if n["event"] == "approval_requested":
        asker = B(n.get("requester_name") or "Someone")
        a = n["action_id"]
        if kind == "password_reset" and n.get("reason") == "leak_alert":
            extra = " They will also be signed out of all sessions." if n.get("revoke_sessions") else ""
            return msg("A leaked-password alert (ticket ", f"#{tid}", ") suggests a password reset for ",
                       B(who), ". Approving points them to the self-service reset page; no password "
                       "is shared." + extra, approve=a)
        if kind == "password_reset":
            return msg(asker, f" is asking for a password reset (ticket #{tid}). Approving points "
                       "them to the self-service reset page; no password is shared.", approve=a)
        if kind == "add_to_group":
            return msg(asker, " asks to add ", B(who), " to the group ", B(group),
                       f" (ticket #{tid}).", approve=a)
        if kind == "remove_from_group":
            return msg(asker, " asks to remove ", B(who), " from the group ", B(group),
                       f" (ticket #{tid}).", approve=a)
        if kind == "disable_account":
            return msg(asker, " asks to DISABLE the account of ", B(who),
                       f" (ticket #{tid}). They will not be able to sign in.", approve=a)
        if kind == "enable_account":
            return msg(asker, " asks to re-enable the account of ", B(who), f" (ticket #{tid}).",
                       approve=a)
        if kind == "agent_action":
            return msg("The AI agent ", B(n.get("agent_name") or "an agent"), " wants to run ", B(n.get("tool") or "a tool"), f" ({n.get('risk') or 'unknown'} risk, ticket #{tid})"
                       + (f": {n['summary']}" if n.get("summary") else "") + ". Approving lets it do this one action once; the firewall does not run it for the agent.", approve=a)
        if kind == "restore_test":
            return msg(asker, " asks to run a TEST RESTORE of ", B(n.get("resource_name") or "a database"), f" (ticket #{tid}). It creates a temporary database "
                       "in the separate sandbox account, which costs a little, and deletes it afterwards. Your production account is not touched.", approve=a)
        if kind == "disable_key":
            return msg(asker, " asks to DISABLE the key ", B(n.get("key_label") or "a key"),
                       f" ({n.get('key_name') or 'no name'}), which belongs to ", B(who), f" (ticket #{tid}). "
                       "Approving does not change anything by itself: your IT admin gets the steps to do it.", approve=a)
        return msg(asker, f" requests an IT change (ticket #{tid}).", approve=a)
    if n["event"] == "resolved":
        if kind == "add_to_group":
            return msg(f"Ticket #{tid}: approved and done. ", T(who), " was added to ", B(group), ".")
        if kind == "remove_from_group":
            return msg(f"Ticket #{tid}: approved and done. ", T(who), " was removed from ",
                       B(group), ".")
        if kind == "disable_account":
            return msg(f"Ticket #{tid}: approved and done. The account of ", T(who), " is disabled.")
        if kind == "enable_account":
            return msg(f"Ticket #{tid}: approved and done. The account of ", T(who), " is enabled.")
        if kind == "agent_action":
            return msg(f"Ticket #{tid}: the agent action was approved. ", T(n.get("detail") or "The agent can continue."))
        if kind == "restore_test":
            return msg(f"Ticket #{tid}: the test restore was approved. ", T(n.get("detail") or "It starts shortly."))
        if kind == "disable_key":
            return msg(f"Ticket #{tid}: the request to disable the key was approved. Please do this now: ", T(n.get("detail") or "open the key in your cloud console and disable it."))
        url = n.get("detail") or ""
        head = f"Ticket #{tid}: your password reset was approved."
        if url.startswith("https://"):
            return msg(head, " Complete it yourself here: ", L("reset your password", url),
                       ". No password is ever sent in chat.")
        return msg(head, " Use your company's self-service password reset page. "
                   "No password is ever sent in chat.")
    if n["event"] == "exposure_alert":
        return msg(f"Security alert, ticket #{tid}: ", T(n.get("detail") or "an exposure was found"),
                   " Review it in the dashboard. Advisory only.")
    if n["event"] == "watchdog_alert":
        return msg(f"Security alert, ticket #{tid}: ", T(n.get("detail") or "new issues were found in your AWS account."),
                   " Review them on the Cloud Watchdog page. Nothing was changed automatically. Advisory only.")
    if n["event"] == "restore_result":
        return msg(f"Ticket #{tid}: ", T(n.get("detail") or "the test restore finished."), " Review it on the Backups page. Advisory only.")
    if n["event"] == "key_reminder":
        return msg(f"Ticket #{tid}: ", T(n.get("detail") or "a key you own needs attention."))
    if n["event"] == "security_alert":
        return msg(f"Security alert, ticket #{tid}: ", T(n.get("detail") or "new high-severity findings."),
                   " Review them on the Security page. Advisory only.")
    if n["event"] == "exposure_alert_user":
        return msg(f"Ticket #{tid}: your work email appeared in a known data breach. ",
                   T(n.get("detail") or ""), " Please change that password wherever you reuse it; "
                   "IT will follow up. No password is ever requested in chat.")
    if n["event"] == "ticket_resolved":
        return msg(f"Ticket #{tid} has been resolved by the IT team.")
    return msg(f"Ticket #{tid} has been passed to a human on the IT team.")
