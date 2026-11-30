"""Teams flavour of the backend client (/bot/teams/*): maps core's neutral names to its fields."""
from dataclasses import dataclass, field

from it_bot_core import crypto
from it_bot_core.backend import HttpBackendBase
from it_bot_core.errors import BackendError, WorkspaceNotRegistered


@dataclass(frozen=True)
class BotConfig:
    aad_tenant_id: str
    app_id: str
    app_secret: str = field(repr=False)


class TeamsBackend(HttpBackendBase):
    def bot_config(self, bot_key: str) -> BotConfig | None:
        """The customer's bot credentials (secret decrypted here), or None for an unknown bot."""
        try:
            d = self._call("GET", f"/bot/teams/bots/{bot_key}")
        except BackendError as e:
            if e.status == 404:
                return None
            raise
        try:
            secret = crypto.decrypt(d["app_secret_enc"])
        except crypto.CryptoError:
            raise WorkspaceNotRegistered(bot_key) from None
        return BotConfig(d["aad_tenant_id"].lower(), d["app_id"].lower(), secret)

    def save_conversation(self, bot_key, email, aad_object_id, conversation_id, service_url):
        self._call("PUT", f"/bot/teams/bots/{bot_key}/conversations", json={
            "email": email, "aad_object_id": aad_object_id,
            "conversation_id": conversation_id, "service_url": service_url})

    def get_conversation(self, bot_key: str, email: str) -> dict | None:
        try:
            return self._call("GET", f"/bot/teams/bots/{bot_key}/conversations",
                              params={"email": email})
        except BackendError as e:
            if e.status == 404:
                return None
            raise

    def create_ticket(self, workspace, email, chat_user_id, text):
        return self._call("POST", "/bot/teams/tickets", json={
            "bot_key": workspace, "email": email, "aad_object_id": chat_user_id, "text": text})

    def decide(self, workspace, email, chat_user_id, action_id, approve):
        return self._call("POST", f"/bot/teams/actions/{action_id}/decision", json={
            "bot_key": workspace, "email": email, "aad_object_id": chat_user_id,
            "approve": approve})

    def notifications(self):
        return [{**n, "workspace": n["bot_key"]} for n in self._call("GET", "/bot/teams/notifications")]

    def ack(self, notification_id, workspace, delivered):
        self._call("POST", f"/bot/teams/notifications/{notification_id}/ack",
                   json={"bot_key": workspace, "delivered": delivered})
