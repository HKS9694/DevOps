import json
import logging

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app import main, provider_factory
from app import models as m
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.fake_graph import CLIENT, DIR, SECRET, FakeGraph

OTHER_DIR = "33333333-3333-3333-3333-333333333333"


@pytest.fixture()
def graph(monkeypatch):
    g = FakeGraph()
    monkeypatch.setattr(provider_factory, "HTTP_CLIENT_FACTORY", g.client)
    return g


@pytest.fixture()
def real(client):
    """Use the real per-tenant provider factory instead of the test fake."""
    main.app.dependency_overrides.pop(main.get_provider_factory, None)
    return client


def body(directory=DIR, secret=SECRET, **kw):
    return {"directory_id": directory, "client_id": CLIENT, "client_secret": secret, **kw}


def register(client, Session, name="A", **kw):
    key = make_tenant(client, name)
    tid = tenant_id_of(Session, name)
    r = client.put(f"/admin/tenants/{tid}/integrations/m365", json=body(**kw), headers=ADMIN)
    assert r.status_code == 200, r.text
    return key, tid


def reset_ticket(client, key):
    return client.post("/tickets", json={"text": "I forgot my password"},
                       headers=hdr(key, "emp@x.com")).json()


def approve(client, key, t):
    return client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                       headers=hdr(key, "boss@x.com")).json()


# ---- registration endpoint
def test_requires_admin_token(client, Session):
    make_tenant(client, "A")
    url = f"/admin/tenants/{tenant_id_of(Session, 'A')}/integrations/m365"
    assert client.put(url, json=body()).status_code == 401
    assert client.put(url, json=body(), headers={"X-Admin-Token": "bad"}).status_code == 401
    assert client.get(url.rsplit("/", 1)[0]).status_code == 401


def test_secret_encrypted_at_rest_never_returned_or_audited(client, Session):
    key, tid = register(client, Session)
    with Session() as db:
        enc = db.scalar(select(m.IdentityIntegration.config_enc))
        assert SECRET not in enc and CLIENT not in enc
        assert SECRET not in "".join(a.detail for a in db.scalars(select(m.AuditLog)))
        assert db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "integration.registered")).one()
    r = client.put(f"/admin/tenants/{tid}/integrations/m365", json=body(), headers=ADMIN)
    assert SECRET not in r.text and r.json()["client_id"] == CLIENT
    listing = client.get(f"/admin/tenants/{tid}/integrations", headers=ADMIN)
    assert listing.json() == [{"provider": "m365", "configured": True}]
    assert SECRET not in listing.text


def test_update_replaces_config_and_audits(client, Session):
    key, tid = register(client, Session)
    r = client.put(f"/admin/tenants/{tid}/integrations/m365",
                   json=body(secret="new-secret"), headers=ADMIN)
    assert r.status_code == 200
    with Session() as db:
        assert len(db.scalars(select(m.IdentityIntegration)).all()) == 1
        events = [a.event for a in db.scalars(select(m.AuditLog))]
        assert "integration.updated" in events


def test_unknown_tenant_and_invalid_config_not_stored(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    assert client.put("/admin/tenants/999/integrations/m365", json=body(),
                      headers=ADMIN).status_code == 404
    for bad in (body(directory="x/../y"), {**body(), "client_id": "nope"},
                body(secret=""), body(sspr_url="http://insecure")):
        r = client.put(f"/admin/tenants/{tid}/integrations/m365", json=bad, headers=ADMIN)
        assert r.status_code == 422 and SECRET not in r.text
    with Session() as db:
        assert db.scalar(select(m.IdentityIntegration)) is None


def test_fails_closed_without_encryption_key(client, Session, monkeypatch):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    monkeypatch.delenv("SLACK_TOKEN_ENCRYPTION_KEY")
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    r = client.put(f"/admin/tenants/{tid}/integrations/m365", json=body(), headers=ADMIN)
    assert r.status_code == 503
    with Session() as db:
        assert db.scalar(select(m.IdentityIntegration)) is None


# ---- real provider through the approval flow (fake Graph underneath)
def test_end_to_end_reset_uses_tenant_integration(real, Session, graph):
    key, _ = register(real, Session)
    t = reset_ticket(real, key)
    assert graph.requests == []  # nothing before approval
    assert approve(real, key, t)["status"] == "done"
    token = [r for r in graph.requests if r.url.host == "login.microsoftonline.com"]
    assert token and token[0].url.path.startswith(f"/{DIR}/")
    assert {r.method for r in graph.graph_requests()} == {"GET"}  # no writes for a reset
    assert real.get("/tickets", headers=hdr(key, "emp@x.com")).json()[0]["status"] == "resolved"


def test_graph_failure_fails_action_and_escalates_without_leaking(real, Session, graph):
    key, _ = register(real, Session)
    graph.force["GET /users"] = 403
    t = reset_ticket(real, key)
    assert approve(real, key, t)["status"] == "failed"
    assert real.get("/tickets", headers=hdr(key, "emp@x.com")).json()[0]["status"] == "escalated"
    with Session() as db:
        row = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "action.failed")).one()
        assert "graph_403" in row.detail and SECRET not in row.detail


def test_user_missing_in_directory_fails_closed(real, Session, graph):
    key, _ = register(real, Session)
    graph.users.clear()
    t = reset_ticket(real, key)
    assert approve(real, key, t)["status"] == "failed"
    with Session() as db:
        assert "user_not_found" in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail


def test_unreadable_config_fails_closed(real, Session, graph, monkeypatch):
    key, _ = register(real, Session)
    monkeypatch.setenv("ENCRYPTION_KEY", Fernet.generate_key().decode())  # key rotated/lost
    t = reset_ticket(real, key)
    assert approve(real, key, t)["status"] == "failed"
    with Session() as db:
        assert "integration_unreadable" in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail
    assert graph.requests == []


# ---- tenant isolation
def test_tenant_without_integration_cannot_use_anothers(real, Session, graph):
    register(real, Session, "A")
    key_b = make_tenant(real, "B")  # no integration
    t = reset_ticket(real, key_b)
    assert approve(real, key_b, t)["status"] == "failed"
    assert graph.requests == []  # tenant A's credentials were never used for B


def test_each_tenant_uses_its_own_directory(real, Session, graph):
    ka, _ = register(real, Session, "A", directory=DIR)
    kb, _ = register(real, Session, "B", directory=OTHER_DIR)
    approve(real, ka, reset_ticket(real, ka))
    approve(real, kb, reset_ticket(real, kb))
    dirs = [r.url.path.split("/")[1] for r in graph.requests
            if r.url.host == "login.microsoftonline.com"]
    assert dirs == [DIR, OTHER_DIR]


def test_listing_shows_only_requested_tenant(client, Session):
    register(client, Session, "A")
    make_tenant(client, "B")
    tid_b = tenant_id_of(Session, "B")
    assert client.get(f"/admin/tenants/{tid_b}/integrations", headers=ADMIN).json() == []


# ---- logs
def test_client_secret_never_logged(real, Session, graph):
    stream = []

    class H(logging.Handler):
        def emit(self, record):
            stream.append(self.format(record))

    from app.logging_config import JsonFormatter, RedactFilter
    h = H()
    h.setFormatter(JsonFormatter())
    h.addFilter(RedactFilter())
    logging.getLogger().addHandler(h)
    try:
        key, _ = register(real, Session)
        graph.force["GET /users"] = 403
        approve(real, key, reset_ticket(real, key))
    finally:
        logging.getLogger().removeHandler(h)
    out = "\n".join(stream)
    assert stream and all(json.loads(x) for x in stream)
    assert SECRET not in out
