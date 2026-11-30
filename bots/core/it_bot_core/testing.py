"""Fakes shared by the adapters' tests (and the contract tests). Never used in production."""
from it_bot_core.errors import (
    BackendError,
    BackendUnavailable,
    GatewayError,
    WorkspaceNotRegistered,
)
from it_bot_core.message import Message, MessageRef


class FakeGateway:
    def __init__(self, users=None, fail_send=False):
        self.users = users or {}          # chat user id -> email
        self.fail_send = fail_send
        self.sent: list[tuple[str, Message]] = []
        self.ephemerals: list[tuple[str, str, str]] = []
        self.updates: list[tuple[MessageRef, Message]] = []

    def user_email(self, user_id):
        return self.users.get(user_id)

    def user_ref_by_email(self, email):
        return next((u for u, e in self.users.items() if e == email), None)

    def send(self, target, message):
        if self.fail_send:
            raise GatewayError("chat_down")
        self.sent.append((target, message))

    def ephemeral(self, channel, user_id, text):
        self.ephemerals.append((channel, user_id, text))

    def update(self, ref, message):
        self.updates.append((ref, message))


class FakeBackend:
    def __init__(self, registered=("W_A",)):
        self.registered = set(registered)
        self.members = {"W_A": {"emp@x.com", "boss@x.com"}}
        self.approver = "boss@x.com"
        self.down = False
        self.ticket = {"id": 7, "category": "password_reset", "status": "waiting_approval",
                       "approval_action_id": 3}
        self.decide_status = "done"
        self.tickets_created, self.decisions, self.acks = [], [], []
        self.pending: list[dict] = []

    def _check(self, workspace):
        if self.down:
            raise BackendUnavailable("down")
        if workspace not in self.registered:
            raise BackendError(404, "workspace not registered")

    def create_ticket(self, workspace, email, chat_user_id, text):
        self._check(workspace)
        if email not in self.members.get(workspace, set()):
            raise BackendError(403, "unknown user")
        self.tickets_created.append((workspace, email, text))
        return self.ticket

    def decide(self, workspace, email, chat_user_id, action_id, approve):
        self._check(workspace)
        self.decisions.append((workspace, email, action_id, approve))
        if email != self.approver:
            raise BackendError(403, "not the named approver")
        if self.decide_status in ("409", "410"):
            raise BackendError(int(self.decide_status), "")
        return {"status": self.decide_status if approve else "rejected"}

    def notifications(self):
        if self.down:
            raise BackendUnavailable("down")
        return list(self.pending)

    def ack(self, notification_id, workspace, delivered):
        if self.down:
            raise BackendUnavailable("down")
        self.acks.append((notification_id, workspace, delivered))


def gateways(mapping):
    def gateway_for(workspace):
        if workspace not in mapping:
            raise WorkspaceNotRegistered(workspace)
        return mapping[workspace]
    return gateway_for


def assert_implements(protocol, cls) -> None:
    """Structural contract check: every public method of the interface exists on the adapter with
    the same parameter names, so an adapter cannot silently drift from what core calls."""
    import inspect
    for name, member in inspect.getmembers(protocol, inspect.isfunction):
        if name.startswith("_"):
            continue
        assert hasattr(cls, name), f"{cls.__name__} is missing {name}()"
        want = [p for p in inspect.signature(member).parameters if p != "self"]
        have = [p for p in inspect.signature(getattr(cls, name)).parameters if p != "self"]
        assert have[:len(want)] == want, f"{cls.__name__}.{name}{tuple(have)} != {protocol.__name__}.{name}{tuple(want)}"
