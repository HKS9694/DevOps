import json
import logging

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app import main, provider_factory
from app import models as m
from app.logging_config import JsonFormatter, RedactFilter
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.fake_google import ADMIN as G_ADMIN
from tests.fake_google import EC_PEM, G_FIN, KEY_PEM, SA, UID_EMP, FakeGoogle
from tests.test_integrations_api import body as m365_body

ADMIN2 = "other-admin@corp.example"


@pytest.fixture()
def gfake(monkeypatch):
    g = FakeGoogle()
    monkeypatch.setattr(provider_factory, "HTTP_CLIENT_FACTORY", g.client)
    return g


@pytest.fixture()
def real(client):
    main.app.dependency_overrides.pop(main.get_provider_factory, None)
    return client


def gbody(admin_email=G_ADMIN, **kw):
    return {"client_email": SA, "private_key": KEY_PEM, "admin_email": admin_email, **kw}


def register_google(client, Session, name="A", **kw):
    key = make_tenant(client, name)
    tid = tenant_id_of(Session, name)
    r = client.put(f"/admin/tenants/{tid}/integrations/google", json=gbody(**kw), headers=ADMIN)
    assert r.status_code == 200, r.text
    return key, tid


def adm(key):
    return hdr(key, "admin@A.com")


def reset(client, key):
    t = client.post("/tickets", json={"text": "I forgot my password"},
                    headers=hdr(key, "emp@x.com")).json()
    return t


def approve(client, key, action_id, user="boss@x.com"):
    return client.post(f"/actions/{action_id}/decision", json={"approve": True},
                       headers=hdr(key, user)).json()


# ---- registration
def test_requires_admin_token(client, Session):
    make_tenant(client, "A")
    url = f"/admin/tenants/{tenant_id_of(Session, 'A')}/integrations/google"
    assert client.put(url, json=gbody()).status_code == 401
    assert client.put(url, json=gbody(), headers={"X-Admin-Token": "x"}).status_code == 401


def test_private_key_encrypted_never_returned_or_audited(client, Session):
    key, tid = register_google(client, Session)
    with Session() as db:
        enc = db.scalar(select(m.IdentityIntegration.config_enc))
        assert "BEGIN" not in enc and SA not in enc
        assert db.scalar(select(m.IdentityIntegration.provider)) == "google"
        assert KEY_PEM[30:80] not in "".join(a.detail for a in db.scalars(select(m.AuditLog)))
    r = client.put(f"/admin/tenants/{tid}/integrations/google", json=gbody(), headers=ADMIN)
    assert r.json()["client_email"] == SA and "BEGIN" not in r.text
    listing = client.get(f"/admin/tenants/{tid}/integrations", headers=ADMIN)
    assert listing.json() == [{"provider": "google", "configured": True}]


@pytest.mark.parametrize("bad", [
    {"private_key": "not a pem"}, {"private_key": EC_PEM}, {"client_email": "x@evil.com"},
    {"admin_email": "nope"}, {"recovery_url": "http://insecure"},
])
def test_invalid_config_not_stored_and_not_echoed(client, Session, bad):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    r = client.put(f"/admin/tenants/{tid}/integrations/google", json={**gbody(), **bad},
                   headers=ADMIN)
    assert r.status_code == 422 and "BEGIN" not in r.text and "not a pem" not in r.text
    with Session() as db:
        assert db.scalar(select(m.IdentityIntegration)) is None


def test_fails_closed_without_encryption_key(client, Session, monkeypatch):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("SLACK_TOKEN_ENCRYPTION_KEY")
    assert client.put(f"/admin/tenants/{tid}/integrations/google", json=gbody(),
                      headers=ADMIN).status_code == 503
    with Session() as db:
        assert db.scalar(select(m.IdentityIntegration)) is None


def test_unknown_tenant(client):
    assert client.put("/admin/tenants/999/integrations/google", json=gbody(),
                      headers=ADMIN).status_code == 404


# ---- one provider per tenant, update, delete
def test_one_provider_per_tenant_in_both_directions(client, Session):
    _, tid = register_google(client, Session)
    r = client.put(f"/admin/tenants/{tid}/integrations/m365", json=m365_body(), headers=ADMIN)
    assert r.status_code == 409 and "google" in r.json()["detail"]
    make_tenant(client, "B")
    tid_b = tenant_id_of(Session, "B")
    assert client.put(f"/admin/tenants/{tid_b}/integrations/m365", json=m365_body(),
                      headers=ADMIN).status_code == 200
    assert client.put(f"/admin/tenants/{tid_b}/integrations/google", json=gbody(),
                      headers=ADMIN).status_code == 409


def test_update_in_place_is_audited(client, Session):
    _, tid = register_google(client, Session)
    client.put(f"/admin/tenants/{tid}/integrations/google",
               json=gbody(admin_email=ADMIN2), headers=ADMIN)
    with Session() as db:
        assert len(db.scalars(select(m.IdentityIntegration)).all()) == 1
        assert "integration.updated" in {a.event for a in db.scalars(select(m.AuditLog))}


def test_delete_then_switch_provider(client, Session):
    _, tid = register_google(client, Session)
    assert client.delete(f"/admin/tenants/{tid}/integrations/m365",
                         headers=ADMIN).status_code == 404
    assert client.delete(f"/admin/tenants/{tid}/integrations/google").status_code == 401
    assert client.delete(f"/admin/tenants/{tid}/integrations/google",
                         headers=ADMIN).json() == {"deleted": True}
    assert client.put(f"/admin/tenants/{tid}/integrations/m365", json=m365_body(),
                      headers=ADMIN).status_code == 200
    with Session() as db:
        events = [a.event for a in db.scalars(select(m.AuditLog))]
        assert "integration.deleted" in events


def test_deleted_integration_fails_closed_for_pending_approvals(real, Session, gfake):
    key, tid = register_google(real, Session)
    t = reset(real, key)
    real.delete(f"/admin/tenants/{tid}/integrations/google", headers=ADMIN)
    assert approve(real, key, t["approval_action_id"])["status"] == "failed"
    assert gfake.requests == []


# ---- end to end with the real GoogleProvider on the fake Google
def test_password_reset_end_to_end_reads_only(real, Session, gfake):
    key, _ = register_google(real, Session)
    t = reset(real, key)
    assert gfake.requests == []  # nothing before approval
    assert approve(real, key, t["approval_action_id"])["status"] == "done"
    assert {r.method for r in gfake.google_requests()} == {"GET"}
    assert all(s.endswith(".readonly") for scopes in gfake.issued for s in scopes)
    with Session() as db:
        n = db.scalars(select(m.Notification).where(m.Notification.event == "resolved")).one()
        assert n.detail == "https://accounts.google.com/signin/recovery"


def test_group_add_end_to_end_stores_canonical_id_and_writes_only_after_approval(
        real, Session, gfake):
    key, _ = register_google(real, Session)
    r = real.post("/actions", headers=adm(key), json={
        "action_type": "add_to_group", "target_email": "emp@x.com", "group_id": "finance@x.com"})
    assert r.status_code == 201, r.text
    assert {q.method for q in gfake.google_requests()} == {"GET"}
    assert all(all(x.endswith(".readonly") for x in s) for s in gfake.issued)
    with Session() as db:
        params = json.loads(db.scalar(select(m.ActionRequest.params)))
        assert params == {"group_id": G_FIN, "group_name": "Finance"}  # canonical id, not email
    assert approve(real, key, r.json()["action_id"])["status"] == "done"
    assert UID_EMP in gfake.members[G_FIN]


def test_disabling_a_google_admin_fails_even_if_our_db_says_regular_user(real, Session, gfake):
    key, _ = register_google(real, Session)
    real.post("/users", json={"email": "root@x.com", "name": "Root", "manager_email": "boss@x.com"},
              headers={"X-API-Key": key})
    r = real.post("/actions", headers=adm(key), json={
        "action_type": "disable_account", "target_email": "root@x.com"})
    assert approve(real, key, r.json()["action_id"])["status"] == "failed"
    assert all(q.method != "PATCH" for q in gfake.google_requests())
    with Session() as db:
        assert "target_is_admin" in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail


def test_google_403_on_write_fails_and_escalates_without_leaking(real, Session, gfake):
    key, _ = register_google(real, Session)
    r = real.post("/actions", headers=adm(key), json={
        "action_type": "disable_account", "target_email": "emp@x.com"})
    gfake.force["PATCH /admin"] = (403, "forbidden")
    assert approve(real, key, r.json()["action_id"])["status"] == "failed"
    assert real.get("/tickets", headers=adm(key)).json()[0]["status"] == "escalated"
    with Session() as db:
        detail = db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail
        assert "google_403:forbidden" in detail and "BEGIN" not in detail


def test_missing_delegation_gives_actionable_code(real, Session, gfake):
    key, _ = register_google(real, Session)
    t = reset(real, key)
    gfake.token_error = (401, "unauthorized_client")
    assert approve(real, key, t["approval_action_id"])["status"] == "failed"
    with Session() as db:
        assert "auth_failed:unauthorized_client" in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail


# ---- fail closed variants
def test_unreadable_or_corrupt_config_fails_closed(real, Session, gfake, monkeypatch):
    key, tid = register_google(real, Session)
    monkeypatch.setenv("ENCRYPTION_KEY", Fernet.generate_key().decode())  # key lost
    t = reset(real, key)
    assert approve(real, key, t["approval_action_id"])["status"] == "failed"
    monkeypatch.delenv("ENCRYPTION_KEY")
    with Session() as db:  # right key, wrong shape
        from app import crypto
        db.scalar(select(m.IdentityIntegration)).config_enc = crypto.encrypt('{"nope": 1}')
        db.commit()
    t2 = reset(real, key)
    assert approve(real, key, t2["approval_action_id"])["status"] == "failed"
    with Session() as db:
        details = [a.detail for a in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed"))]
        assert all("integration_unreadable" in d for d in details)
    assert gfake.requests == []


@pytest.mark.parametrize("rows,code", [
    ([("okta", "x")], "unsupported_provider"),
    ([("m365", "x"), ("google", "y")], "integration_conflict"),
])
def test_unsupported_or_ambiguous_integrations_fail_closed(real, Session, gfake, rows, code):
    from app import crypto
    key = make_tenant(real, "A")
    tid = tenant_id_of(Session, "A")
    with Session() as db:
        for provider, _ in rows:
            db.add(m.IdentityIntegration(tenant_id=tid, provider=provider,
                                         config_enc=crypto.encrypt("{}")))
        db.commit()
    t = reset(real, key)
    assert approve(real, key, t["approval_action_id"])["status"] == "failed"
    with Session() as db:
        assert code in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail


# ---- tenant isolation
def test_each_tenant_uses_its_own_service_account_subject(real, Session, gfake):
    gfake.allowed_subjects = {G_ADMIN, ADMIN2}
    ka, _ = register_google(real, Session, "A", admin_email=G_ADMIN)
    kb, _ = register_google(real, Session, "B", admin_email=ADMIN2)
    approve(real, ka, reset(real, ka)["approval_action_id"])
    approve(real, kb, reset(real, kb)["approval_action_id"])
    assert gfake.subjects == [G_ADMIN, ADMIN2]


def test_tenant_without_integration_cannot_borrow_anothers(real, Session, gfake):
    register_google(real, Session, "A")
    kb = make_tenant(real, "B")
    t = reset(real, kb)
    assert approve(real, kb, t["approval_action_id"])["status"] == "failed"
    assert gfake.requests == []


def test_listing_is_per_tenant(client, Session):
    register_google(client, Session, "A")
    make_tenant(client, "B")
    assert client.get(f"/admin/tenants/{tenant_id_of(Session, 'B')}/integrations",
                      headers=ADMIN).json() == []


# ---- logs
def test_private_key_never_logged(real, Session, gfake):
    stream = []

    class H(logging.Handler):
        def emit(self, record):
            stream.append(self.format(record))

    h = H()
    h.setFormatter(JsonFormatter())
    h.addFilter(RedactFilter())
    logging.getLogger().addHandler(h)
    try:
        key, _ = register_google(real, Session)
        gfake.force["GET /admin/directory/v1/users"] = (403, "forbidden")
        approve(real, key, reset(real, key)["approval_action_id"])
        real.put("/admin/tenants/1/integrations/google", json=gbody(private_key="bad"),
                 headers=ADMIN)
    finally:
        logging.getLogger().removeHandler(h)
    out = "\n".join(stream)
    assert stream and all(json.loads(x) for x in stream)
    assert "BEGIN" not in out and KEY_PEM[40:80] not in out
