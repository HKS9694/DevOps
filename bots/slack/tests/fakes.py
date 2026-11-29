from it_slack_bot.backend import BackendError, BackendUnavailable
from it_slack_bot.core import WorkspaceNotRegistered
from it_slack_bot.gateway import GatewayError


class FakeGateway:
    def __init__(self, users=None, fail_post=False):
        self.users = users or {}          # slack user id -> email
        self.fail_post = fail_post
        self.posts, self.ephemerals, self.updates = [], [], []

    def user_email(self, slack_user_id):
        return self.users.get(slack_user_id)

    def user_id_by_email(self, email):
        return next((u for u, e in self.users.items() if e == email), None)

    def post(self, channel, text, blocks=None):
        if self.fail_post:
            raise GatewayError("slack_down")
        self.posts.append((channel, text, blocks))

    def post_ephemeral(self, channel, user, text):
        self.ephemerals.append((channel, user, text))

    def update(self, channel, ts, text, blocks=None):
        self.updates.append((channel, ts, text, blocks))


class FakeBackend:
    def __init__(self, token_enc="", registered=("T_A",)):
        self.token_enc = token_enc
        self.registered = set(registered)
        self.members = {"T_A": {"emp@x.com", "boss@x.com"}}  # tenant membership per workspace
        self.approver = "boss@x.com"
        self.down = False
        self.ticket = {"id": 7, "category": "password_reset", "status": "waiting_approval",
                       "approval_action_id": 3}
        self.decide_status = "done"
        self.tickets_created, self.decisions, self.acks = [], [], []
        self.pending = []

    def _check(self, team_id):
        if self.down:
            raise BackendUnavailable("down")
        if team_id not in self.registered:
            raise BackendError(404, "workspace not registered")

    def workspace_token_enc(self, team_id):
        self._check(team_id)
        return self.token_enc

    def create_ticket(self, team_id, email, slack_user_id, text):
        self._check(team_id)
        if email not in self.members.get(team_id, set()):
            raise BackendError(403, "unknown user")
        self.tickets_created.append((team_id, email, text))
        return self.ticket

    def decide(self, team_id, email, slack_user_id, action_id, approve):
        self._check(team_id)
        self.decisions.append((team_id, email, action_id, approve))
        if email != self.approver:
            raise BackendError(403, "not the named approver")
        if self.decide_status in ("409", "410"):
            raise BackendError(int(self.decide_status), "")
        return {"status": self.decide_status if approve else "rejected"}

    def notifications(self):
        if self.down:
            raise BackendUnavailable("down")
        return list(self.pending)

    def ack(self, notification_id, team_id, delivered):
        if self.down:
            raise BackendUnavailable("down")
        self.acks.append((notification_id, team_id, delivered))


def gateways(mapping):
    def gateway_for(team_id):
        if team_id not in mapping:
            raise WorkspaceNotRegistered(team_id)
        return mapping[team_id]
    return gateway_for
