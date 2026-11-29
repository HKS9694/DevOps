import httpx
import pytest

from it_slack_bot.backend import BackendError, BackendUnavailable, HttpBackend


def client(handler):
    return HttpBackend("http://backend", "bot-secret", transport=httpx.MockTransport(handler))


def test_sends_service_token_and_payload():
    seen = {}

    def h(req):
        seen["token"] = req.headers["x-bot-token"]
        seen["body"] = req.content
        return httpx.Response(201, json={"id": 1})
    assert client(h).create_ticket("T_A", "a@x.com", "U1", "hi") == {"id": 1}
    assert seen["token"] == "bot-secret" and b"T_A" in seen["body"]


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
