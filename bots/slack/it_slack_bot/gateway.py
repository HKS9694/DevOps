"""Slack Web API as a ChatGateway. Renders neutral messages as Block Kit and escapes everything."""
from it_bot_core.errors import GatewayError
from it_bot_core.message import B, L, Message, MessageRef

APPROVE_ID, REJECT_ID = "decision_approve", "decision_reject"


def esc(text: str) -> str:
    """Escapes Slack control characters so names/groups can't inject mentions or links."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def esc_url(url: str) -> str:
    return esc(url).replace("|", "%7C")


def render(message: Message) -> str:
    """Neutral message -> Slack mrkdwn. Every user-supplied part is escaped exactly once."""
    out = []
    for p in message.parts:
        if isinstance(p, B):
            out.append(f"*{esc(p.s)}*")
        elif isinstance(p, L):
            out.append(f"<{esc_url(p.url)}|{esc(p.label)}>" if p.url.startswith("https://")
                       else esc(p.label))
        else:
            out.append(esc(p.s))
    return "".join(out)


def section(text: str) -> dict:
    return {"type": "section", "text": {"type": "mrkdwn", "text": text}}


def blocks_for(text: str, approve_action_id: int | None) -> list | None:
    if approve_action_id is None:
        return None
    return [section(text), {"type": "actions", "elements": [
        {"type": "button", "action_id": APPROVE_ID, "style": "primary",
         "text": {"type": "plain_text", "text": "Approve"}, "value": str(approve_action_id)},
        {"type": "button", "action_id": REJECT_ID, "style": "danger",
         "text": {"type": "plain_text", "text": "Reject"}, "value": str(approve_action_id)}]}]


class WebClientGateway:
    """Real implementation. Never logs the token or API responses."""

    def __init__(self, token: str):
        from slack_sdk import WebClient
        self._c = WebClient(token=token)

    def _safe(self, fn, **kw):
        from slack_sdk.errors import SlackApiError
        try:
            return fn(**kw)
        except SlackApiError as e:
            raise GatewayError(str(e.response.get("error", "slack_error"))) from None
        except Exception:
            raise GatewayError("slack_unreachable") from None

    def user_email(self, user_id):
        r = self._safe(self._c.users_info, user=user_id)
        user = r.get("user") or {}
        if user.get("is_bot") or user.get("deleted"):
            return None
        return (user.get("profile") or {}).get("email")

    def user_ref_by_email(self, email):
        try:
            r = self._safe(self._c.users_lookupByEmail, email=email)
        except GatewayError as e:
            if str(e) == "users_not_found":
                return None
            raise
        return r["user"]["id"]

    def send(self, target, message):
        text = render(message)
        self._safe(self._c.chat_postMessage, channel=target, text=text,
                   blocks=blocks_for(text, message.approve_action_id))

    def ephemeral(self, channel, user_id, text):
        self._safe(self._c.chat_postEphemeral, channel=channel, user=user_id, text=esc(text))

    def update(self, ref: MessageRef, message: Message):
        """Keeps the original request text and replaces the buttons with the outcome line."""
        text = f"{ref.original}\n{render(message)}" if ref.original else render(message)
        self._safe(self._c.chat_update, channel=ref.channel, ts=ref.id, text=text,
                   blocks=[section(text)])
