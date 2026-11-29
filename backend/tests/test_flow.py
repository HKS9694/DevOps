import pytest
from sqlalchemy import select

from app import models as m
from app.integrations import FakeIdentityProvider
from tests.conftest import hdr, make_tenant


def reset_ticket(client, key):
    r = client.post("/tickets", json={"text": "I forgot my password"},
                    headers=hdr(key, "emp@x.com"))
    assert r.status_code == 201
    return r.json()


def test_happy_path_reset_requires_manager_approval(client, provider):
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    assert t["status"] == "waiting_approval"
    assert provider.sent == []  # nothing happens before approval
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(key, "boss@x.com"))
    assert r.json()["status"] == "done"
    assert provider.sent == ["emp@x.com"]
    assert client.get("/tickets", headers=hdr(key, "emp@x.com")).json()[0]["status"] == "resolved"


def test_self_approval_blocked(client, provider):
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(key, "emp@x.com"))
    assert r.status_code == 403 and provider.sent == []


def test_wrong_approver_blocked(client, provider):
    key = make_tenant(client, "A")
    client.post("/users", json={"email": "other@x.com", "name": "O"},
                headers={"X-API-Key": key})
    t = reset_ticket(client, key)
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(key, "other@x.com"))
    assert r.status_code == 403 and provider.sent == []


def test_no_manager_escalates(client):
    key = make_tenant(client, "A")
    r = client.post("/tickets", json={"text": "password reset please"},
                    headers=hdr(key, "boss@x.com"))
    assert r.json()["status"] == "escalated" and r.json()["approval_action_id"] is None


def test_reject_escalates(client, provider):
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": False},
                    headers=hdr(key, "boss@x.com"))
    assert r.json()["status"] == "rejected" and provider.sent == []


def test_provider_failure_marks_failed_and_escalates(client, Session):
    from app import main
    main.app.dependency_overrides[main.get_provider_factory] = (
        lambda: (lambda db, tid: FakeIdentityProvider(fail=True)))
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(key, "boss@x.com"))
    assert r.json()["status"] == "failed"
    assert client.get("/tickets", headers=hdr(key, "emp@x.com")).json()[0]["status"] == "escalated"


def test_expired_approval(client, Session, provider):
    from datetime import timedelta
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    with Session() as db:
        a = db.get(m.ActionRequest, t["approval_action_id"])
        a.expires_at = m.now() - timedelta(minutes=1)
        db.commit()
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(key, "boss@x.com"))
    assert r.status_code == 410 and provider.sent == []


def test_tenant_isolation(client):
    ka = make_tenant(client, "A")
    kb = make_tenant(client, "B")
    t = reset_ticket(client, ka)
    assert client.get("/tickets", headers=hdr(kb, "emp@x.com")).json() == []
    # tenant B's approver cannot see or decide tenant A's action
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(kb, "boss@x.com"))
    assert r.status_code == 404
    # tenant A's key cannot act as tenant B's user
    assert client.get("/tickets", headers=hdr(ka, "nobody@x.com")).status_code == 403


def test_invalid_api_key(client):
    assert client.get("/tickets", headers=hdr("bad", "emp@x.com")).status_code == 401


def test_audit_written_and_append_only(client, Session):
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                headers=hdr(key, "boss@x.com"))
    with Session() as db:
        events = [r.event for r in db.scalars(select(m.AuditLog))]
        assert {"ticket.created", "action.requested", "action.approved",
                "action.executed"} <= set(events)
        row = db.scalars(select(m.AuditLog)).first()
        row.detail = "tamper"
        with pytest.raises(RuntimeError):
            db.commit()


def test_no_integration_configured_fails_closed(client, Session):
    from app import main
    del main.app.dependency_overrides[main.get_provider_factory]  # use the real default
    key = make_tenant(client, "A")
    t = reset_ticket(client, key)
    r = client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                    headers=hdr(key, "boss@x.com"))
    assert r.json()["status"] == "failed"  # never "done" without a real provider
    assert client.get("/tickets", headers=hdr(key, "emp@x.com")).json()[0]["status"] == "escalated"
    with Session() as db:
        row = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "action.failed")).one()
        assert "no_integration" in row.detail
