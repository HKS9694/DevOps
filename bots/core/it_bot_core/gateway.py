from typing import Protocol

from it_bot_core.message import Message, MessageRef


class ChatGateway(Protocol):
    """One company's chat workspace/tenant. Errors surface as GatewayError."""

    def user_email(self, user_id: str) -> str | None:
        """The verified email of a chat user (from the platform, never from message text)."""

    def user_ref_by_email(self, email: str) -> str | None:
        """Where to send a direct message to this person, or None if they cannot be reached."""

    def send(self, target: str, message: Message) -> None:
        """Send to a user_ref or a conversation/channel id."""

    def ephemeral(self, channel: str, user_id: str, text: str) -> None:
        """A note only this user sees (platforms without that send a normal message)."""

    def update(self, ref: MessageRef, message: Message) -> None:
        """Replace a message we sent earlier (used to remove buttons after a decision)."""
