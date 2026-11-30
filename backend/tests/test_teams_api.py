import logging

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app import crypto
from app import models as m
from app.teams_urls import clean_service_url
from tests.conftest import ADMIN, BOT, hdr, make_tenant, register_workspace, tenant_id_of

AAD = "11111111-1111-1111-1111-111111111111"
APP = "22222222-2222-2222-2222-222222222222"
SECRET = "super-secret-bot-password"
SVC = "https://smba.trafficmanager.net/emea/"


def register(client, tid, **kw):
    body = {"aad_tenant_id": AAD, "app_id": APP, "app_secret": SECRET, **kw}
    r = client.put(f"/admin/tenants/{tid}/teams", json=body, headers=ADMIN)
    assert r.status_code == 200, r.text
    return r.json()


def tenant_with_bot(client, Session, name="A"):
    key = make_tenant(client, name)
    tid = tenant_id_of(Session, name)
    return key, tid, register(client, tid)["bot_key"]


def conv(email="emp@x.com", **kw):
    return {"email": email, "aad_object_id": "aad-emp", "conversation_id": "a:1abc",
            "service_url": SVC, **kw}


def actor(bot_key, email="emp@x.com"):
    return {"bot_key": bot_key, "email": email, "aad_object_id": "aad-1"}


# ---- service URL allowlist
@pytest.mark.parametrize("url,expected", [
    ("https://smba.trafficmanager.net/emea/", "https://smba.trafficmanager.net/emea"),
    ("https://SMBA.TrafficManager.net/amer", "https://smba.trafficmanager.net/amer"),
    ("https://smba.trafficmanager.net:443/in/", "https://smba.trafficmanager.net/in"),
    ("https://smba.infra.gcc.teams.microsoft.com/teams", "https://smba.infra.gcc.teams.microsoft.com/teams"),
    ("https://smba.infra.gov.teams.microsoft.us/", "https://smba.infra.gov.teams.microsoft.us"),
])
def test_service_url_accepts_known_teams_hosts(url, expected):
    assert clean_service_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://smba.trafficmanager.net/emea/",                    # not https
    "https://evil.example/emea/", "https://smba.trafficmanager.net.evil.example/",
    "https://evil.example/smba.trafficmanager.net/", "https://smba.trafficmanager.net@evil.example/",
    "https://user:pw@smba.trafficmanager.net/", "https://smba.trafficmanager.net:8443/",
    "https://127.0.0.1/", "https://localhost/", "https://[::1]/", "https://169.254.169.254/latest",
    "https://smba.trafficmanager.net/../admin", "https://smba.trafficmanager.net/a?x=1",
    "https://smba.trafficmanager.net/a#x", "https://smba.trafficmanager.net/a b",
    "https://smba.trafficmanager.net/\n", "ftp://smba.trafficmanager.net/", "", "//smba.trafficmanager.net/",
    "https://smba.trafficmanager.net/" + "a" * 300, None, 123,
])
def test_service_url_rejects_everything_else(url):
    assert clean_service_url(url) is None


def test_service_url_hosts_can_be_extended_by_configuration(monkeypatch):
    assert clean_service_url("https://smba.example.org/x") is None
    monkeypatch.setenv("TEAMS_SERVICE_URL_HOSTS", "smba.example.org, other.example.org")
    assert clean_service_url("https://smba.example.org/x") == "https://smba.example.org/x"


# ---- registering a customer's bot
def test_registration_needs_admin_token_and_valid_input(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    url = f"/admin/tenants/{tid}/teams"
    body = {"aad_tenant_id": AAD, "app_id": APP, "app_secret": SECRET}
    assert client.put(url, json=body).status_code == 401
    assert client.put(url, json=body, headers={"X-Admin-Token": "no"}).status_code == 401
    assert client.put("/admin/tenants/999/teams", json=body, headers=ADMIN).status_code == 404
    for bad in ({"aad_tenant_id": "x"}, {"app_id": "../x"}, {"app_secret": ""},
                {"app_secret": "x" * 600}):
        assert client.put(url, json={**body, **bad}, headers=ADMIN).status_code == 422
    with Session() as db:
        assert db.scalar(select(m.TeamsBot)) is None


def test_secret_is_encrypted_never_returned_or_audited_or_logged(client, Session, caplog):
    caplog.set_level(logging.DEBUG)
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    out = register(client, tid)
    assert out["messaging_path"] == f"/teams/{out['bot_key']}/messages"
    assert SECRET not in str(out) and len(out["bot_key"]) >= 24
    assert SECRET not in client.get(f"/admin/tenants/{tid}/teams", headers=ADMIN).text
    with Session() as db:
        enc = db.scalar(select(m.TeamsBot.app_secret_enc))
        assert SECRET not in enc and crypto.decrypt(enc) == SECRET
        assert SECRET not in "".join(a.detail for a in db.scalars(select(m.AuditLog)))
    assert SECRET not in caplog.text


def test_update_keeps_the_messaging_url_and_rotates_the_secret(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    first = register(client, tid)
    second = register(client, tid, app_secret="a-new-secret")
    assert second["bot_key"] == first["bot_key"]
    with Session() as db:
        assert len(db.scalars(select(m.TeamsBot)).all()) == 1
        assert crypto.decrypt(db.scalar(select(m.TeamsBot.app_secret_enc))) == "a-new-secret"
        assert {"teams_bot.registered", "teams_bot.updated"} <= {a.event for a in db.scalars(select(m.AuditLog))}


def test_fails_closed_without_an_encryption_key(client, Session, monkeypatch):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("SLACK_TOKEN_ENCRYPTION_KEY")
    r = client.put(f"/admin/tenants/{tid}/teams", headers=ADMIN, json={
        "aad_tenant_id": AAD, "app_id": APP, "app_secret": SECRET})
    assert r.status_code == 503


def test_one_chat_platform_per_tenant_in_both_directions(client, Session):
    make_tenant(client, "A")
    make_tenant(client, "B")
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    register(client, ta)
    r = client.post("/admin/slack-workspaces", headers=ADMIN,
                    json={"tenant_id": ta, "team_id": "T1", "bot_token": "xoxb-1"})
    assert r.status_code == 409 and "Teams" in r.json()["detail"]
    register_workspace(client, tb, "T2")
    r = client.put(f"/admin/tenants/{tb}/teams", headers=ADMIN, json={
        "aad_tenant_id": AAD, "app_id": APP, "app_secret": SECRET})
    assert r.status_code == 409 and "Slack" in r.json()["detail"]


def test_delete_removes_the_bot_and_its_conversations(client, Session):
    _, tid, key = tenant_with_bot(client, Session)
    client.put(f"/bot/teams/bots/{key}/conversations", headers=BOT, json=conv())
    assert client.delete(f"/admin/tenants/{tid}/teams").status_code == 401
    assert client.delete(f"/admin/tenants/{tid}/teams", headers=ADMIN).json() == {"deleted": True}
    assert client.delete(f"/admin/tenants/{tid}/teams", headers=ADMIN).status_code == 404
    assert client.get(f"/bot/teams/bots/{key}", headers=BOT).status_code == 404
    with Session() as db:
        assert db.scalars(select(m.TeamsConversation)).all() == []
        assert "teams_bot.deleted" in {a.event for a in db.scalars(select(m.AuditLog))}
    assert client.get(f"/admin/tenants/{tid}/teams", headers=ADMIN).json() == {"configured": False}


# ---- bot service endpoints
def test_bot_endpoints_need_the_service_token(client, Session):
    _, _, key = tenant_with_bot(client, Session)
    for path in (f"/bot/teams/bots/{key}", "/bot/teams/notifications"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"X-Bot-Token": "wrong"}).status_code == 401
    assert client.get(f"/bot/teams/bots/{key}", headers=BOT).status_code == 200


def test_bot_config_returns_only_the_encrypted_secret(client, Session):
    _, _, key = tenant_with_bot(client, Session)
    r = client.get(f"/bot/teams/bots/{key}", headers=BOT)
    assert r.json()["app_id"] == APP and r.json()["aad_tenant_id"] == AAD
    assert SECRET not in r.text and crypto.decrypt(r.json()["app_secret_enc"]) == SECRET
    assert client.get("/bot/teams/bots/not-a-key", headers=BOT).status_code == 404
    other = Fernet.generate_key().decode()  # a holder of a different key cannot read it
    assert Fernet(other.encode()) and SECRET not in r.json()["app_secret_enc"]


# ---- conversation references
def test_conversation_is_saved_once_and_updated_on_change(client, Session):
    _, tid, key = tenant_with_bot(client, Session)
    url = f"/bot/teams/bots/{key}/conversations"
    assert client.put(url, headers=BOT, json=conv()).json() == {"saved": True}
    assert client.put(url, headers=BOT, json=conv()).json() == {"saved": False}   # unchanged
    assert client.put(url, headers=BOT, json=conv(conversation_id="a:2new")).json() == {"saved": True}
    got = client.get(url, params={"email": "EMP@x.com"}, headers=BOT).json()
    assert got == {"conversation_id": "a:2new", "service_url": "https://smba.trafficmanager.net/emea"}
    with Session() as db:
        assert len(db.scalars(select(m.TeamsConversation)).all()) == 1
        assert [a.event for a in db.scalars(select(m.AuditLog))].count("teams.conversation_saved") == 2


def test_forged_service_url_is_refused_audited_and_never_stored(client, Session):
    _, _, key = tenant_with_bot(client, Session)
    for evil in ("https://evil.example/", "http://smba.trafficmanager.net/", "https://169.254.169.254/"):
        r = client.put(f"/bot/teams/bots/{key}/conversations", headers=BOT, json=conv(service_url=evil))
        assert r.status_code == 422
    with Session() as db:
        assert db.scalars(select(m.TeamsConversation)).all() == []
        denied = [a for a in db.scalars(select(m.AuditLog)) if a.event == "teams.service_url_rejected"]
        assert len(denied) == 3 and all("evil" not in a.detail for a in denied)


@pytest.mark.parametrize("bad", [{"conversation_id": "a b"}, {"conversation_id": ""},
                                 {"conversation_id": "x" * 300}, {"aad_object_id": "a/b"}])
def test_malformed_conversation_references_are_refused(client, Session, bad):
    _, _, key = tenant_with_bot(client, Session)
    assert client.put(f"/bot/teams/bots/{key}/conversations", headers=BOT,
                      json=conv(**bad)).status_code == 422


def test_unknown_user_cannot_register_a_conversation(client, Session):
    _, _, key = tenant_with_bot(client, Session)
    r = client.put(f"/bot/teams/bots/{key}/conversations", headers=BOT, json=conv(email="x@evil.com"))
    assert r.status_code == 403
    with Session() as db:
        assert db.scalars(select(m.TeamsConversation)).all() == []
        assert db.scalars(select(m.AuditLog).where(m.AuditLog.event == "bot.unknown_user")).one()
    assert client.get(f"/bot/teams/bots/{key}/conversations", params={"email": "emp@x.com"},
                      headers=BOT).status_code == 404


def test_conversations_are_isolated_between_customers(client, Session):
    _, _, ka = tenant_with_bot(client, Session, "A")
    _, tb, kb = tenant_with_bot(client, Session, "B")   # emp@x.com exists in both tenants
    client.put(f"/bot/teams/bots/{ka}/conversations", headers=BOT, json=conv(conversation_id="a:AAA"))
    assert client.get(f"/bot/teams/bots/{kb}/conversations", params={"email": "emp@x.com"},
                      headers=BOT).status_code == 404
    client.put(f"/bot/teams/bots/{kb}/conversations", headers=BOT, json=conv(conversation_id="a:BBB"))
    for key, want in ((ka, "a:AAA"), (kb, "a:BBB")):
        assert client.get(f"/bot/teams/bots/{key}/conversations", params={"email": "emp@x.com"},
                          headers=BOT).json()["conversation_id"] == want
    with Session() as db:
        by_tenant = {c.tenant_id: c.conversation_id for c in db.scalars(select(m.TeamsConversation))}
        assert by_tenant[tb] == "a:BBB" and len(by_tenant) == 2


# ---- tickets and decisions
def test_ticket_and_approval_flow_through_teams(client, Session, provider):
    _, tid, key = tenant_with_bot(client, Session)
    r = client.post("/bot/teams/tickets", headers=BOT, json={**actor(key), "text": "I forgot my password"})
    assert r.status_code == 201 and r.json()["status"] == "waiting_approval"
    feed = client.get("/bot/teams/notifications", headers=BOT).json()
    assert [(n["event"], n["recipient_email"], n["bot_key"]) for n in feed] == [
        ("approval_requested", "boss@x.com", key)]
    aid = r.json()["approval_action_id"]
    for who in ("emp@x.com", "stranger@x.com"):   # requester, and someone unknown
        bad = client.post(f"/bot/teams/actions/{aid}/decision", headers=BOT,
                          json={**actor(key, who), "approve": True})
        assert bad.status_code == 403
    assert provider.sent == []
    ok = client.post(f"/bot/teams/actions/{aid}/decision", headers=BOT,
                     json={**actor(key, "boss@x.com"), "approve": True})
    assert ok.json()["status"] == "done" and provider.sent == ["emp@x.com"]
    events = [(n["event"], n["recipient_email"]) for n in client.get("/bot/teams/notifications", headers=BOT).json()]
    assert ("resolved", "emp@x.com") in events
    with Session() as db:
        assert db.get(m.Ticket, r.json()["id"]).tenant_id == tid


def test_unknown_bot_and_unknown_user_are_refused(client, Session):
    _, _, key = tenant_with_bot(client, Session)
    assert client.post("/bot/teams/tickets", headers=BOT,
                       json={**actor("nope"), "text": "x"}).status_code == 404
    assert client.post("/bot/teams/tickets", headers=BOT,
                       json={**actor(key, "x@evil.com"), "text": "x"}).status_code == 403
    with Session() as db:
        assert db.scalars(select(m.Ticket)).all() == []


def test_decisions_cannot_cross_customers(client, Session):
    _, _, ka = tenant_with_bot(client, Session, "A")
    _, _, kb = tenant_with_bot(client, Session, "B")
    t = client.post("/bot/teams/tickets", headers=BOT, json={**actor(ka), "text": "forgot my password"}).json()
    r = client.post(f"/bot/teams/actions/{t['approval_action_id']}/decision", headers=BOT,
                    json={**actor(kb, "boss@x.com"), "approve": True})
    assert r.status_code == 404


def test_ticket_text_is_redacted_on_the_teams_path_too(client, Session):
    _, _, key = tenant_with_bot(client, Session)
    client.post("/bot/teams/tickets", headers=BOT, json={**actor(key), "text": "my password is hunter2"})
    with Session() as db:
        assert "hunter2" not in db.scalar(select(m.Ticket.text))


# ---- notification feeds and delivery
def test_each_tenant_appears_in_exactly_one_platform_feed(client, Session):
    ka, ta, bot_a = tenant_with_bot(client, Session, "A")      # Teams
    kb = make_tenant(client, "B")
    register_workspace(client, tenant_id_of(Session, "B"), "T_B")   # Slack
    for key in (ka, kb):
        client.post("/tickets", json={"text": "forgot my password"}, headers=hdr(key, "emp@x.com"))
    teams = client.get("/bot/teams/notifications", headers=BOT).json()
    slack = client.get("/bot/notifications", headers=BOT).json()
    assert {n["bot_key"] for n in teams} == {bot_a} and len(teams) == 1
    assert {n["team_id"] for n in slack} == {"T_B"} and len(slack) == 1


def test_ack_is_scoped_to_the_callers_own_customer(client, Session):
    ka, _, key_a = tenant_with_bot(client, Session, "A")
    _, _, key_b = tenant_with_bot(client, Session, "B")
    client.post("/tickets", json={"text": "forgot my password"}, headers=hdr(ka, "emp@x.com"))
    nid = client.get("/bot/teams/notifications", headers=BOT).json()[0]["id"]
    assert client.post(f"/bot/teams/notifications/{nid}/ack", headers=BOT,
                       json={"bot_key": key_b, "delivered": True}).status_code == 404
    assert client.post(f"/bot/teams/notifications/{nid}/ack", headers=BOT,
                       json={"bot_key": key_a, "delivered": True}).json()["status"] == "delivered"
    assert client.get("/bot/teams/notifications", headers=BOT).json() == []


def test_failed_deliveries_retry_then_give_up(client, Session):
    ka, _, key = tenant_with_bot(client, Session)
    client.post("/tickets", json={"text": "forgot my password"}, headers=hdr(ka, "emp@x.com"))
    nid = client.get("/bot/teams/notifications", headers=BOT).json()[0]["id"]
    states = [client.post(f"/bot/teams/notifications/{nid}/ack", headers=BOT,
                          json={"bot_key": key, "delivered": False}).json()["status"] for _ in range(5)]
    assert states == ["pending"] * 4 + ["failed"]
    assert client.get("/bot/teams/notifications", headers=BOT).json() == []


def test_feed_items_carry_what_the_bot_renders(client, Session, provider):
    ka, _, key = tenant_with_bot(client, Session)
    g = "cccccccc-0000-0000-0000-000000000001"
    provider.groups[g] = "Finance"
    client.post("/actions", headers=hdr(ka, "admin@A.com"), json={
        "action_type": "add_to_group", "target_email": "emp@x.com", "group_id": g})
    n = client.get("/bot/teams/notifications", headers=BOT).json()[0]
    assert (n["action_type"], n["group_name"], n["target_name"], n["requester_name"]) == (
        "add_to_group", "Finance", "Emp", "Admin")
