"""Slack Web API behind an interface (fake in tests)."""
from typing import Protocol


class GatewayError(Exception):
    pass


class SlackGateway(Protocol):
    def user_email(self, slack_user_id: str) -> str | None: ...
    def user_id_by_email(self, email: str) -> str | None: ...
    def post(self, channel: str, text: str, blocks: list | None = None) -> None: ...
    def post_ephemeral(self, channel: str, user: str, text: str) -> None: ...
    def update(self, channel: str, ts: str, text: str, blocks: list | None = None) -> None: ...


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

    def user_email(self, slack_user_id):
        r = self._safe(self._c.users_info, user=slack_user_id)
        user = r.get("user") or {}
        if user.get("is_bot") or user.get("deleted"):
            return None
        return (user.get("profile") or {}).get("email")

    def user_id_by_email(self, email):
        try:
            r = self._safe(self._c.users_lookupByEmail, email=email)
        except GatewayError as e:
            if str(e) == "users_not_found":
                return None
            raise
        return r["user"]["id"]

    def post(self, channel, text, blocks=None):
        self._safe(self._c.chat_postMessage, channel=channel, text=text, blocks=blocks)

    def post_ephemeral(self, channel, user, text):
        self._safe(self._c.chat_postEphemeral, channel=channel, user=user, text=text)

    def update(self, channel, ts, text, blocks=None):
        self._safe(self._c.chat_update, channel=channel, ts=ts, text=text, blocks=blocks or [])
