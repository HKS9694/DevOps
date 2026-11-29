import json
import logging

from sqlalchemy import select

from app import models as m
from app.integrations import FakeIdentityProvider
from app.logging_config import JsonFormatter, RedactFilter
from tests.conftest import ADMIN, BOT, make_tenant, register_workspace, tenant_id_of


def who(team, email, slack="U1"):
    return {"team_id": team, "email": email, "slack_user_id": slack}


def setup_one(client, Session, name="A", team="T_A"):
    make_tenant(client, name)
    register_workspace(client, tenant_id_of(Session, name), team)


def bot_reset_ticket(client, team="T_A"):
    r = client.post("/bot/tickets", headers=BOT,
                    json={**who(team, "emp@x.com"), "text": "I forgot my password"})
    assert r.status_code == 201, r.text
    return r.json()


# ---- auth
def test_bot_endpoints_need_token(client, Session):
    setup_one(client, Session)
    assert client.get("/bot/notifications").status_code == 401
    assert client.get("/bot/notifications", headers={"X-Bot-Token": "no"}).status_code == 401
    assert client.get("/bot/notifications", headers=BOT).status_code == 200


def test_bot_disabled_when_token_unset(client, monkeypatch):
    monkeypatch.delenv("BOT_SERVICE_TOKEN")
    assert client.get("/bot/notifications", headers={"X-Bot-Token": ""}).status_code == 503


def test_register_workspace_needs_admin_token(client, Session):
    make_tenant(client, "A")
    r = client.post("/admin/slack-workspaces",
                    json={"tenant_id": 1, "team_id": "T", "bot_token": "x"})
    assert r.status_code == 401


# ---- workspace registration / encryption
def test_token_encrypted_at_rest_and_never_returned_plain(client, Session):
    setup_one(client, Session)
    with Session() as db:
        enc = db.scalar(select(m.SlackWorkspace.bot_token_enc))
    assert enc and "xoxb-secret" not in enc
    r = client.get("/bot/workspaces/T_A", headers=BOT)
    assert r.json()["bot_token_enc"] == enc and "xoxb-secret" not in r.text


def test_duplicate_workspace_and_unknown_tenant(client, Session):
    setup_one(client, Session)
    r = client.post("/admin/slack-workspaces", headers=ADMIN,
                    json={"tenant_id": 1, "team_id": "T_A", "bot_token": "x"})
    assert r.status_code == 409
    r = client.post("/admin/slack-workspaces", headers=ADMIN,
                    json={"tenant_id": 999, "team_id": "T_Z", "bot_token": "x"})
    assert r.status_code == 404


def test_register_fails_closed_without_encryption_key(client, Session, monkeypatch):
    make_tenant(client, "A")
    monkeypatch.delenv("SLACK_TOKEN_ENCRYPTION_KEY")
    r = client.post("/admin/slack-workspaces", headers=ADMIN,
                    json={"tenant_id": tenant_id_of(Session, "A"), "team_id": "T", "bot_token": "x"})
    assert r.status_code == 503
    with Session() as db:
        assert db.scalar(select(m.SlackWorkspace)) is None


def test_registration_audited_without_token(client, Session):
    setup_one(client, Session)
    with Session() as db:
        row = db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "slack_workspace.registered")).one()
        assert "xoxb" not in row.detail


# ---- happy path: ticket -> approval notification -> decision -> requester notification
def test_full_flow_with_notifications(client, Session, provider):
    setup_one(client, Session)
    t = bot_reset_ticket(client)
    assert t["status"] == "waiting_approval"

    notes = client.get("/bot/notifications", headers=BOT).json()
    assert [(n["event"], n["recipient_email"], n["team_id"]) for n in notes] == [
        ("approval_requested", "boss@x.com", "T_A")]
    assert notes[0]["action_id"] == t["approval_action_id"]
    assert notes[0]["requester_name"] == "Emp"

    r = client.post(f"/bot/actions/{t['approval_action_id']}/decision", headers=BOT,
                    json={**who("T_A", "boss@x.com", "U2"), "approve": True})
    assert r.json()["status"] == "done" and provider.sent == ["emp@x.com"]

    notes = client.get("/bot/notifications", headers=BOT).json()
    resolved = [n for n in notes if n["event"] == "resolved"]
    assert len(resolved) == 1 and resolved[0]["recipient_email"] == "emp@x.com"


def test_reject_and_provider_failure_notify_requester(client, Session):
    from app import main
    setup_one(client, Session)
    t = bot_reset_ticket(client)
    client.post(f"/bot/actions/{t['approval_action_id']}/decision", headers=BOT,
                json={**who("T_A", "boss@x.com"), "approve": False})
    ev = [n["event"] for n in client.get("/bot/notifications", headers=BOT).json()]
    assert "escalated" in ev

    main.app.dependency_overrides[main.get_provider_factory] = (
        lambda: (lambda db, tid: FakeIdentityProvider(fail=True)))
    t2 = bot_reset_ticket(client)
    r = client.post(f"/bot/actions/{t2['approval_action_id']}/decision", headers=BOT,
                    json={**who("T_A", "boss@x.com"), "approve": True})
    assert r.json()["status"] == "failed"
    assert [n["event"] for n in client.get("/bot/notifications", headers=BOT).json()
            ].count("escalated") == 2


# ---- permission failures
def test_wrong_user_cannot_approve(client, Session, provider):
    setup_one(client, Session)
    with Session() as db:
        tid = db.scalar(select(m.Tenant.id))
        db.add(m.User(tenant_id=tid, email="other@x.com", name="O"))
        db.commit()
    t = bot_reset_ticket(client)
    for email in ("other@x.com", "emp@x.com"):  # a random colleague, and the requester
        r = client.post(f"/bot/actions/{t['approval_action_id']}/decision", headers=BOT,
                        json={**who("T_A", email), "approve": True})
        assert r.status_code == 403
    assert provider.sent == []


def test_unknown_user_blocked_and_audited(client, Session):
    setup_one(client, Session)
    r = client.post("/bot/tickets", headers=BOT,
                    json={**who("T_A", "stranger@evil.com", "UBAD"), "text": "password reset"})
    assert r.status_code == 403
    with Session() as db:
        assert db.scalars(select(m.Ticket)).first() is None
        row = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "bot.unknown_user")).one()
        assert "UBAD" in row.detail and "stranger" not in row.detail


def test_unknown_workspace(client, Session):
    setup_one(client, Session)
    r = client.post("/bot/tickets", headers=BOT,
                    json={**who("T_NOPE", "emp@x.com"), "text": "password"})
    assert r.status_code == 404


# ---- tenant isolation
def test_tenant_isolation(client, Session):
    setup_one(client, Session, "A", "T_A")
    setup_one(client, Session, "B", "T_B")
    t = bot_reset_ticket(client, "T_A")

    # B's workspace cannot resolve A's users or touch A's actions
    r = client.post(f"/bot/actions/{t['approval_action_id']}/decision", headers=BOT,
                    json={**who("T_B", "boss@x.com"), "approve": True})
    assert r.status_code == 404
    # a user known only in A is unknown through B's workspace
    with Session() as db:
        tid_a = db.scalar(select(m.User.tenant_id).where(m.User.email == "admin@a.com"))
        db.add(m.User(tenant_id=tid_a, email="only-a@x.com", name="OA"))
        db.commit()
    r = client.post("/bot/tickets", headers=BOT,
                    json={**who("T_B", "only-a@x.com"), "text": "password"})
    assert r.status_code == 403

    # notifications are tagged with the right workspace and cannot be acked cross-tenant
    notes = client.get("/bot/notifications", headers=BOT).json()
    assert {n["team_id"] for n in notes} == {"T_A"}
    nid = notes[0]["id"]
    r = client.post(f"/bot/notifications/{nid}/ack", headers=BOT,
                    json={"team_id": "T_B", "delivered": True})
    assert r.status_code == 404
    assert client.get("/bot/notifications", headers=BOT).json()  # still pending


def test_tenant_without_workspace_has_no_notifications_exposed(client, Session):
    setup_one(client, Session, "A", "T_A")
    make_tenant(client, "B")  # no Slack workspace
    with Session() as db:
        tid_b = db.scalar(select(m.User.tenant_id).where(m.User.email == "admin@b.com"))
        emp = db.scalar(select(m.User).where(m.User.tenant_id == tid_b,
                                             m.User.email == "emp@x.com"))
        from app import services
        services.create_ticket(db, emp, "forgot my password")
    assert client.get("/bot/notifications", headers=BOT).json() == []


# ---- delivery / external failure
def test_ack_delivered_and_retry_then_fail(client, Session):
    setup_one(client, Session)
    bot_reset_ticket(client)
    nid = client.get("/bot/notifications", headers=BOT).json()[0]["id"]

    # Slack API failure: stays pending until the attempt limit, then marked failed
    for i in range(4):
        r = client.post(f"/bot/notifications/{nid}/ack", headers=BOT,
                        json={"team_id": "T_A", "delivered": False})
        assert r.json()["status"] == "pending", i
    r = client.post(f"/bot/notifications/{nid}/ack", headers=BOT,
                    json={"team_id": "T_A", "delivered": False})
    assert r.json()["status"] == "failed"
    assert client.get("/bot/notifications", headers=BOT).json() == []
    with Session() as db:
        assert db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "notification.failed")).one()


def test_ack_delivered_is_idempotent(client, Session):
    setup_one(client, Session)
    bot_reset_ticket(client)
    nid = client.get("/bot/notifications", headers=BOT).json()[0]["id"]
    for _ in range(2):
        r = client.post(f"/bot/notifications/{nid}/ack", headers=BOT,
                        json={"team_id": "T_A", "delivered": True})
        assert r.json()["status"] == "delivered"
    assert client.get("/bot/notifications", headers=BOT).json() == []


# ---- secrets
def test_tokens_not_logged(client, Session):
    stream = []

    class H(logging.Handler):
        def emit(self, record):
            stream.append(self.format(record))

    h = H()
    h.setFormatter(JsonFormatter())
    h.addFilter(RedactFilter())
    logging.getLogger().addHandler(h)
    try:
        setup_one(client, Session)
        bot_reset_ticket(client)
        client.get("/bot/notifications", headers=BOT)
        client.get("/bot/notifications", headers={"X-Bot-Token": "wrong-bot-token"})
    finally:
        logging.getLogger().removeHandler(h)
    out = "\n".join(stream)
    assert stream and all(json.loads(x) for x in stream)
    for secret in ("xoxb-secret", "test-bot-token", "wrong-bot-token"):
        assert secret not in out


def test_notifications_expose_action_details_for_rendering(client, Session, provider):
    from tests.conftest import hdr
    key = make_tenant(client, "A")
    register_workspace(client, tenant_id_of(Session, "A"), "T_A")
    g = "cccccccc-0000-0000-0000-000000000001"
    provider.groups[g] = "Finance"
    provider.sspr_url = "https://sspr.corp.example/"
    r = client.post("/actions", headers=hdr(key, "admin@A.com"), json={
        "action_type": "add_to_group", "target_email": "emp@x.com", "group_id": g})
    assert r.status_code == 201
    n = client.get("/bot/notifications", headers=BOT).json()[0]
    assert (n["event"], n["action_type"], n["group_name"], n["target_name"]) == (
        "approval_requested", "add_to_group", "Finance", "Emp")
    client.post(f"/bot/actions/{r.json()['action_id']}/decision", headers=BOT,
                json={**who("T_A", "boss@x.com"), "approve": True})
    t = bot_reset_ticket(client)
    client.post(f"/bot/actions/{t['approval_action_id']}/decision", headers=BOT,
                json={**who("T_A", "boss@x.com"), "approve": True})
    resolved = [x for x in client.get("/bot/notifications", headers=BOT).json()
                if x["event"] == "resolved"]
    by_type = {x["action_type"]: x for x in resolved}
    assert by_type["password_reset"]["detail"] == "https://sspr.corp.example/"
    assert by_type["add_to_group"]["detail"] is None
