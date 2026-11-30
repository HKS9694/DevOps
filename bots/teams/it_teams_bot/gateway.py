"""One customer's Teams chats as a ChatGateway (see it_bot_core.gateway)."""
import re

from it_bot_core.errors import BackendError, BackendUnavailable, GatewayError
from it_bot_core.message import Message, MessageRef, msg

from it_teams_bot.backend import TeamsBackend
from it_teams_bot.cards import card_activity, message_activity, render
from it_teams_bot.connector import ConnectorClient, ConnectorError

_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}$")


class TeamsGateway:
    """Inbound use: built with the activity's service URL and conversation (replies, roster lookup).
    Proactive use: built without context; it learns where to send from the backend's stored
    conversation references."""

    def __init__(self, connector: ConnectorClient, backend: TeamsBackend, bot_key: str,
                 service_url: str | None = None, conversation_id: str | None = None):
        self._c = connector
        self._backend = backend
        self._bot_key = bot_key
        self._service_url = service_url
        self._conversation_id = conversation_id
        self._svc_by_conversation: dict[str, str] = {}
        self._emails: dict[str, str | None] = {}

    # ---- identity
    def user_email(self, user_id: str) -> str | None:
        """The user's email from the chat platform's roster (we never use message text for this)."""
        if user_id in self._emails:
            return self._emails[user_id]
        if not (self._service_url and self._conversation_id):
            raise GatewayError("no_conversation_context")
        try:
            m = self._c.get_member(self._service_url, self._conversation_id, user_id)
        except ConnectorError as e:
            raise GatewayError(e.reason) from None
        email = str(m.get("email") or m.get("userPrincipalName") or "").strip().lower()
        self._emails[user_id] = email if _EMAIL.match(email) else None
        return self._emails[user_id]

    def user_ref_by_email(self, email: str) -> str | None:
        try:
            ref = self._backend.get_conversation(self._bot_key, email)
        except (BackendError, BackendUnavailable):
            raise GatewayError("backend") from None
        if not ref:
            return None
        self._svc_by_conversation[ref["conversation_id"]] = ref["service_url"]
        return ref["conversation_id"]

    # ---- sending
    def _service_for(self, conversation_id: str) -> str:
        svc = self._svc_by_conversation.get(conversation_id) or (
            self._service_url if conversation_id == self._conversation_id else None)
        if not svc:
            raise GatewayError("unknown_conversation")
        return svc

    def send(self, target: str, message: Message) -> None:
        try:
            self._c.send_activity(self._service_for(target), target, message_activity(message))
        except ConnectorError as e:
            raise GatewayError(e.reason) from None

    def ephemeral(self, channel: str, user_id: str, text: str) -> None:
        self.send(channel, msg(text))        # Teams has no ephemeral messages: a normal 1:1 note

    def update(self, ref: MessageRef, message: Message) -> None:
        """Replaces the card (buttons gone). ref.original is already-rendered Markdown context."""
        body = f"{ref.original}\n\n{render(message)}" if ref.original else render(message)
        activity = card_activity(body, message.plain())
        try:
            self._c.update_activity(self._service_for(ref.channel), ref.channel, ref.id, activity)
        except ConnectorError as e:
            raise GatewayError(e.reason) from None
