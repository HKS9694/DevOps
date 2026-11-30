from it_bot_core.testing import FakeBackend as _CoreBackend
from it_bot_core.testing import FakeGateway, gateways  # noqa: F401 - re-exported for the tests


class FakeBackend(_CoreBackend):
    """Core's fake plus what the Slack app needs: the encrypted bot token per workspace."""

    def __init__(self, token_enc="", registered=("T_A",)):
        super().__init__(registered)
        self.token_enc = token_enc
        self.members = {"T_A": {"emp@x.com", "boss@x.com"}}

    def workspace_token_enc(self, team_id):
        self._check(team_id)
        return self.token_enc
