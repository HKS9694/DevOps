import httpx
import pytest
from it_bot_core.errors import BackendError, BackendUnavailable

from it_slack_bot.backend import SlackBackend


def client(handler):
    return SlackBackend("http://backend", "bot-secret", transport=httpx.MockTransport(handler))


def test_sends_service_token_and_slack_field_names():
    seen = {}

    def h(req):
        seen["token"] = req.headers["x-bot-token"]
        seen["body"] = req.read()
        return httpx.Response(201, json={"id": 1})
    assert client(h).create_ticket("T_A", "a@x.com", "U1", "hi") == {"id": 1}
    assert seen["token"] == "bot-secret"
    assert b'"team_id":"T_A"' in seen["body"].replace(b" ", b"") and b"slack_user_id" in seen["body"]


def test_decision_payload():
    seen = {}

    def h(req):
        seen["path"], seen["body"] = req.url.path, req.read()
        return httpx.Response(200, json={"status": "done"})
    assert client(h).decide("T_A", "b@x.com", "U2", 3, True) == {"status": "done"}
    assert seen["path"] == "/bot/actions/3/decision" and b"approve" in seen["body"]


def test_notifications_are_normalised_to_workspace():
    items = [{"id": 1, "team_id": "T_A", "event": "resolved"}]
    out = client(lambda r: httpx.Response(200, json=items)).notifications()
    assert out[0]["workspace"] == "T_A" and out[0]["id"] == 1


def test_ack_uses_team_id():
    seen = {}

    def h(req):
        seen["body"] = req.read()
        return httpx.Response(200, json={"status": "delivered"})
    client(h).ack(5, "T_A", True)
    assert b"T_A" in seen["body"] and b"delivered" in seen["body"]


def test_4xx_is_backend_error():
    c = client(lambda r: httpx.Response(403, json={"detail": "unknown user"}))
    with pytest.raises(BackendError) as e:
        c.create_ticket("T_A", "a@x.com", "U1", "hi")
    assert e.value.status == 403


def test_5xx_and_network_errors_are_unavailable():
    with pytest.raises(BackendUnavailable):
        client(lambda r: httpx.Response(502)).notifications()

    def boom(req):
        raise httpx.ConnectError("refused")
    with pytest.raises(BackendUnavailable):
        client(boom).notifications()
