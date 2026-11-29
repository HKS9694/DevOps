"""Bot behaviour, independent of Bolt. Phase 6 will extract the shared parts for Teams."""
import logging
from collections.abc import Callable

from it_slack_bot.backend import Backend, BackendError, BackendUnavailable
from it_slack_bot.gateway import GatewayError, SlackGateway
from it_slack_bot.redact import redact

log = logging.getLogger("slackbot")

NOT_REGISTERED = ("I couldn't match your Slack account to an IT account for your company. "
                  "Please contact your IT admin.")
TRY_LATER = "I couldn't reach the IT system just now. Please try again in a few minutes."
CANT_VERIFY = "I couldn't verify your Slack identity. Please try again or contact your IT admin."
PASSWORD_WARNING = "Never share passwords or tokens in chat."

APPROVE_ID, REJECT_ID = "decision_approve", "decision_reject"


class WorkspaceNotRegistered(Exception):
    pass


def esc(text: str) -> str:
    """Escapes Slack control characters so names/groups can't inject mentions or links."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def esc_url(url: str) -> str:
    return esc(url).replace("|", "%7C")


def approval_blocks(text: str, action_id: int) -> list:
    return [
        {"type": "section", "text": {"type": "mrkdwn", "text": text}},
        {"type": "actions", "elements": [
            {"type": "button", "action_id": APPROVE_ID, "style": "primary",
             "text": {"type": "plain_text", "text": "Approve"}, "value": str(action_id)},
            {"type": "button", "action_id": REJECT_ID, "style": "danger",
             "text": {"type": "plain_text", "text": "Reject"}, "value": str(action_id)}]}]


class Bot:
    def __init__(self, backend: Backend, gateway_for: Callable[[str], SlackGateway]):
        self.backend = backend
        self.gateway_for = gateway_for  # team_id -> gateway; raises WorkspaceNotRegistered

    # ---- employee -> ticket
    def handle_text(self, team_id: str, slack_user_id: str, text: str) -> str:
        """Returns the reply to show the requester."""
        text = text.strip()
        if not text:
            return "Tell me what you need help with, e.g. `/it I can't print`."
        try:
            email = self.gateway_for(team_id).user_email(slack_user_id)
        except WorkspaceNotRegistered:
            return NOT_REGISTERED
        except GatewayError:
            return CANT_VERIFY
        if not email:
            return CANT_VERIFY
        try:
            t = self.backend.create_ticket(team_id, email, slack_user_id, redact(text))
        except BackendError as e:
            return NOT_REGISTERED if e.status == 403 else TRY_LATER
        except BackendUnavailable:
            return TRY_LATER
        return self._ticket_reply(t)

    @staticmethod
    def _ticket_reply(t: dict) -> str:
        head = f"Ticket #{t['id']} ({t['category'].replace('_', ' ')}): "
        if t["status"] == "waiting_approval":
            return head + ("I've asked your manager to approve a password reset. I'll message "
                           f"you when it's decided. {PASSWORD_WARNING}")
        if t["status"] == "escalated":
            return head + "I've passed this to a human on the IT team."
        return head + "logged. The IT team will follow up."

    # ---- approver buttons
    def handle_decision(self, team_id: str, slack_user_id: str, action_id: int, approve: bool,
                        channel: str, ts: str, original_text: str) -> str:
        """Returns a short outcome label (used by tests/logs). Never trusts who the message was
        meant for: the clicker's own verified email goes to the backend, which decides."""
        try:
            gw = self.gateway_for(team_id)
            email = gw.user_email(slack_user_id)
        except (WorkspaceNotRegistered, GatewayError):
            return "unverified"
        if not email:
            return "unverified"
        try:
            res = self.backend.decide(team_id, email, slack_user_id, action_id, approve)
        except BackendError as e:
            if e.status in (403, 404):
                self._try(gw.post_ephemeral, channel, slack_user_id,
                          "You're not allowed to decide this request.")
                return "forbidden"
            if e.status in (409, 410):
                label = ("expired" if e.status == 410 else "already decided")
                self._try(gw.update, channel, ts, f"{original_text}\n_This request is {label}._",
                          [self._section(f"{original_text}\n_This request is {label}._")])
                return label
            self._try(gw.post_ephemeral, channel, slack_user_id, TRY_LATER)
            return "error"
        except BackendUnavailable:
            self._try(gw.post_ephemeral, channel, slack_user_id, TRY_LATER)
            return "unavailable"
        verdict = {"done": "Approved", "rejected": "Rejected",
                   "failed": "Approved (the reset could not be completed; escalated to IT)"
                   }.get(res["status"], res["status"])
        txt = f"{original_text}\n*{verdict}* by <@{slack_user_id}>."
        self._try(gw.update, channel, ts, txt, [self._section(txt)])
        return res["status"]

    @staticmethod
    def _section(text: str) -> dict:
        return {"type": "section", "text": {"type": "mrkdwn", "text": text}}

    @staticmethod
    def _try(fn, *a):
        try:
            fn(*a)
        except GatewayError:
            log.warning("slack call failed")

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
                gw = self.gateway_for(n["team_id"])
                uid = gw.user_id_by_email(n["recipient_email"])
                if uid:
                    text, blocks = self._render(n)
                    gw.post(uid, text, blocks)
                    ok = True
            except (WorkspaceNotRegistered, GatewayError):
                ok = False
            try:
                self.backend.ack(n["id"], n["team_id"], ok)
            except (BackendError, BackendUnavailable):
                log.warning("could not ack notification")
                continue
            delivered += ok
        return delivered

    @staticmethod
    def _render(n: dict) -> tuple[str, list | None]:
        kind = n.get("action_type") or "password_reset"
        who = esc(n.get("target_name") or "the user")
        group = esc(n.get("group_name") or "the group")
        if n["event"] == "approval_requested":
            asker = esc(n.get("requester_name") or "Someone")
            ask = {
                "password_reset": f"*{asker}* is asking for a password reset (ticket "
                                  f"#{n['ticket_id']}). Approving points them to the self-service "
                                  "reset page; no password is shared.",
                "add_to_group": f"*{asker}* asks to add *{who}* to the group *{group}* "
                                f"(ticket #{n['ticket_id']}).",
                "remove_from_group": f"*{asker}* asks to remove *{who}* from the group "
                                     f"*{group}* (ticket #{n['ticket_id']}).",
                "disable_account": f"*{asker}* asks to DISABLE the account of *{who}* "
                                   f"(ticket #{n['ticket_id']}). They will not be able to sign in.",
                "enable_account": f"*{asker}* asks to re-enable the account of *{who}* "
                                  f"(ticket #{n['ticket_id']}).",
            }.get(kind, f"*{asker}* requests an IT change (ticket #{n['ticket_id']}).")
            return ask, approval_blocks(ask, n["action_id"])
        if n["event"] == "resolved":
            tid = n["ticket_id"]
            done = {
                "add_to_group": f"Ticket #{tid}: approved and done. {who} was added to *{group}*.",
                "remove_from_group": f"Ticket #{tid}: approved and done. {who} was removed from "
                                     f"*{group}*.",
                "disable_account": f"Ticket #{tid}: approved and done. The account of {who} "
                                   "is disabled.",
                "enable_account": f"Ticket #{tid}: approved and done. The account of {who} "
                                  "is enabled.",
            }.get(kind)
            if done:
                return done, None
            text = f"Ticket #{tid}: your password reset was approved."
            url = n.get("detail") or ""
            if url.startswith("https://"):
                text += f" Complete it yourself here: <{esc_url(url)}|reset your password>."
            else:
                text += " Use your company's self-service password reset page."
            return text + " No password is ever sent in chat.", None
        if n["event"] == "ticket_resolved":
            return f"Ticket #{n['ticket_id']} has been resolved by the IT team.", None
        return f"Ticket #{n['ticket_id']} has been passed to a human on the IT team.", None
