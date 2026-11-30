import httpx
import pytest
from cryptography.fernet import Fernet
from it_bot_core.errors import BackendError, BackendUnavailable, WorkspaceNotRegistered

from it_teams_bot.backend import TeamsBackend


def client(handler):
    return TeamsBackend("http://backend", "bot-secret", transport=httpx.MockTransport(handler))


@pytest.fixture()
def key(monkeypatch):
    k = Fernet.generate_key().decode()
    monkeypatch.setenv("ENCRYPTION_KEY", k)
    return k


def test_bot_config_decrypts_the_secret_locally_and_hides_it_from_repr(key):
    enc = Fernet(key.encode()).encrypt(b"the-app-secret").decode()
    cfg = client(lambda r: httpx.Response(200, json={
        "aad_tenant_id": "AAAA", "app_id": "BBBB", "app_secret_enc": enc})).bot_config("k1")
    assert (cfg.aad_tenant_id, cfg.app_id, cfg.app_secret) == ("aaaa", "bbbb", "the-app-secret")
    assert "the-app-secret" not in repr(cfg)


def test_unknown_bot_is_none_and_undecryptable_secret_is_not_registered(key, monkeypatch):
    assert client(lambda r: httpx.Response(404, json={"detail": "x"})).bot_config("nope") is None
    other = Fernet.generate_key().decode()
    enc = Fernet(other.encode()).encrypt(b"s").decode()
    with pytest.raises(WorkspaceNotRegistered):
        client(lambda r: httpx.Response(200, json={
            "aad_tenant_id": "a", "app_id": "b", "app_secret_enc": enc})).bot_config("k")


def test_field_mapping_and_paths():
    seen = []

    def h(req):
        seen.append((req.method, req.url.path, dict(req.url.params), req.read()))
        return httpx.Response(200, json={"id": 1, "status": "done"})
    c = client(h)
    c.create_ticket("k1", "e@x.com", "29:u", "hi")
    c.decide("k1", "e@x.com", "29:u", 3, True)
    c.save_conversation("k1", "e@x.com", "aad", "a:1", "https://smba.trafficmanager.net/emea")
    c.get_conversation("k1", "e@x.com")
    c.ack(5, "k1", False)
    paths = [(m, p) for m, p, *_ in seen]
    assert paths == [("POST", "/bot/teams/tickets"), ("POST", "/bot/teams/actions/3/decision"),
                     ("PUT", "/bot/teams/bots/k1/conversations"),
                     ("GET", "/bot/teams/bots/k1/conversations"),
                     ("POST", "/bot/teams/notifications/5/ack")]
    assert seen[3][2] == {"email": "e@x.com"} and b'"bot_key":"k1"' in seen[0][3].replace(b" ", b"")


def test_notifications_are_normalised_to_workspace_and_missing_conversation_is_none():
    c = client(lambda r: httpx.Response(200, json=[{"id": 1, "bot_key": "k1"}]))
    assert c.notifications()[0]["workspace"] == "k1"
    assert client(lambda r: httpx.Response(404, json={"detail": "x"})).get_conversation("k", "e") is None


def test_errors_map_to_core_exceptions():
    with pytest.raises(BackendError) as e:
        client(lambda r: httpx.Response(403, json={"detail": "unknown user"})).create_ticket("k", "e", "u", "t")
    assert e.value.status == 403
    with pytest.raises(BackendUnavailable):
        client(lambda r: httpx.Response(502)).notifications()
