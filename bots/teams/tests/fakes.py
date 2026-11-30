from it_bot_core.errors import BackendError
from it_bot_core.testing import FakeBackend as _CoreBackend

from it_teams_bot.backend import BotConfig
from it_teams_bot.connector import ConnectorError

APP = "22222222-2222-2222-2222-222222222222"
AAD = "11111111-1111-1111-1111-111111111111"
SVC = "https://smba.trafficmanager.net/emea/"
CONV = "a:1AbCdEf"
BOT_KEY = "botkey-A"


class FakeBackend(_CoreBackend):
    """Core's fake plus the Teams-specific calls."""

    def __init__(self, registered=(BOT_KEY,)):
        super().__init__(registered)
        self.members = {BOT_KEY: {"emma@acme.test", "boss@acme.test"}, "botkey-B": {"emma@acme.test"}}
        self.approver = "boss@acme.test"
        self.configs = {BOT_KEY: BotConfig(AAD, APP, "secret-A"),
                        "botkey-B": BotConfig("33333333-3333-3333-3333-333333333333",
                                              "44444444-4444-4444-4444-444444444444", "secret-B")}
        self.conversations: dict[tuple[str, str], dict] = {}
        self.saved: list[tuple] = []

    def bot_config(self, bot_key):
        if self.down:
            from it_bot_core.errors import BackendUnavailable
            raise BackendUnavailable("down")
        return self.configs.get(bot_key)

    def save_conversation(self, bot_key, email, aad_object_id, conversation_id, service_url):
        self._check(bot_key)
        if email not in self.members.get(bot_key, set()):
            raise BackendError(403, "unknown user")
        self.saved.append((bot_key, email, aad_object_id, conversation_id, service_url))
        self.conversations[(bot_key, email)] = {"conversation_id": conversation_id,
                                                "service_url": service_url}

    def get_conversation(self, bot_key, email):
        return self.conversations.get((bot_key, email))


class FakeConnector:
    """Records what the bot would send to Teams; no network."""

    def __init__(self, members=None):
        self.members = members if members is not None else {
            "29:emma": {"email": "emma@acme.test", "aadObjectId": "aad-emma"},
            "29:boss": {"email": "boss@acme.test", "aadObjectId": "aad-boss"},
            "29:other": {"email": "other@acme.test", "aadObjectId": "aad-other"},
            "29:ghost": {"aadObjectId": "aad-ghost"}}                      # no email on record
        self.sent: list[tuple[str, str, dict]] = []
        self.updated: list[tuple[str, str, str, dict]] = []
        self.member_calls: list[tuple] = []
        self.fail_send = False

    def get_member(self, service_url, conversation_id, member_id):
        self.member_calls.append((service_url, conversation_id, member_id))
        if member_id not in self.members:
            raise ConnectorError("http_404")
        return self.members[member_id]

    def send_activity(self, service_url, conversation_id, activity):
        if self.fail_send:
            raise ConnectorError("http_500")
        self.sent.append((service_url, conversation_id, activity))
        return "act-1"

    def update_activity(self, service_url, conversation_id, activity_id, activity):
        self.updated.append((service_url, conversation_id, activity_id, activity))

    # helpers for assertions
    def texts(self):
        return [a["attachments"][0]["content"]["body"][0]["text"] for _, _, a in self.sent]
