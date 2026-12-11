import json
import logging

from sqlalchemy import select

from app import models as m
from app.logging_config import JsonFormatter, RedactFilter, redact
from tests.conftest import ADMIN, hdr, make_tenant


def test_admin_requires_token(client):
    body = {"name": "A", "admin_email": "a@a.com"}
    assert client.post("/admin/tenants", json=body).status_code == 401
    assert client.post("/admin/tenants", json=body,
                       headers={"X-Admin-Token": "wrong"}).status_code == 401
    assert client.post("/admin/tenants", json=body, headers=ADMIN).status_code == 201


def test_admin_disabled_when_token_unset(client, monkeypatch):
    monkeypatch.delenv("ADMIN_TOKEN")
    r = client.post("/admin/tenants", json={"name": "A", "admin_email": "a@a.com"},
                    headers={"X-Admin-Token": ""})
    assert r.status_code == 503


def test_rotate_key(client, Session):
    key = make_tenant(client, "A")
    r = client.post("/tenant/api-key/rotate", headers=hdr(key, "admin@A.com"))
    assert r.status_code == 200
    new = r.json()["api_key"]
    assert new != key
    assert client.get("/actions/pending", headers=hdr(key, "admin@A.com")).status_code == 401
    assert client.get("/actions/pending", headers=hdr(new, "admin@A.com")).status_code == 200
    with Session() as db:
        row = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "apikey.rotated")).one()
        assert key not in row.detail and new not in row.detail


def test_rotate_requires_admin(client):
    key = make_tenant(client, "A")
    r = client.post("/tenant/api-key/rotate", headers=hdr(key, "emp@x.com"))
    assert r.status_code == 403
    assert client.get("/actions/pending", headers=hdr(key, "emp@x.com")).status_code == 200  # still valid


def test_rotate_tenant_isolation(client):
    ka = make_tenant(client, "A")
    kb = make_tenant(client, "B")
    # A's key cannot rotate B's key by claiming B's admin
    assert client.post("/tenant/api-key/rotate",
                       headers=hdr(ka, "admin@B.com")).status_code == 403
    assert client.get("/actions/pending", headers=hdr(kb, "admin@B.com")).status_code == 200


def test_users_cannot_self_promote(client):
    key = make_tenant(client, "A")
    client.post("/users", json={"email": "z@x.com", "name": "Z", "is_admin": True},
                headers={"X-API-Key": key})
    assert client.post("/tenant/api-key/rotate", headers=hdr(key, "z@x.com")).status_code == 403


def test_request_id_header(client):
    r = client.get("/actions/pending", headers={"X-Request-ID": "abc123"})
    assert r.headers["X-Request-ID"] == "abc123"
    assert client.get("/actions/pending").headers["X-Request-ID"]


def test_no_secrets_in_logs(client):
    stream = []

    class H(logging.Handler):
        def emit(self, record):
            stream.append(self.format(record))

    h = H()
    h.setFormatter(JsonFormatter())
    h.addFilter(RedactFilter())
    root = logging.getLogger()
    root.addHandler(h)
    try:
        key = make_tenant(client, "A")
        client.get("/actions/pending", headers=hdr(key, "emp@x.com"))
        client.get("/actions/pending", headers=hdr("itk_badbadbad", "emp@x.com"))
        new = client.post("/tenant/api-key/rotate",
                          headers=hdr(key, "admin@A.com")).json()["api_key"]
        logging.getLogger("app").error("oops X-API-Key: %s password=hunter2", new)
    finally:
        root.removeHandler(h)
    out = "\n".join(stream)
    assert stream and all(json.loads(line)["request_id"] for line in stream)
    for secret in (key, new, "itk_badbadbad", "test-admin-token", "hunter2"):
        assert secret not in out


def test_redact():
    assert "abc" not in redact("password=abc")
    assert "itk_xyz" not in redact("key itk_xyz")


# ---- health endpoints (Phase 10)
def test_liveness_and_readiness_are_public_and_reveal_nothing(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json() == {"ok": True}
    r = client.get("/readyz")
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert "/healthz" not in client.get("/openapi.json").json()["paths"]


def test_readiness_is_a_bare_503_when_the_database_fails(client):
    from app import main

    class Broken:
        def execute(self, *a, **k):
            raise RuntimeError("password authentication failed for user admin at db.internal")

    main.app.dependency_overrides[main.get_db] = lambda: Broken()
    r = client.get("/readyz")
    assert r.status_code == 503 and r.json() == {"ok": False} and "password" not in r.text


# ---- database URL from parts (Phase 10)
def test_database_url_prefers_the_full_url_then_parts_then_local(monkeypatch):
    from app.db import database_url
    for k in ("DATABASE_URL", "DB_HOST", "DB_USER", "DB_PASSWORD", "DB_NAME", "DB_PORT", "DB_SSLMODE"):
        monkeypatch.delenv(k, raising=False)
    assert database_url() == "sqlite:///./local.db"
    monkeypatch.setenv("DB_HOST", "db.internal")
    monkeypatch.setenv("DB_USER", "app")
    monkeypatch.setenv("DB_PASSWORD", "p@ss/w:rd#1")
    monkeypatch.setenv("DB_NAME", "helpdesk")
    url = database_url()
    assert url.startswith("postgresql+psycopg2://app:") and "@db.internal:5432/helpdesk" in url and url.endswith("sslmode=require")
    assert "p@ss/w:rd#1" not in url and "p%40ss%2Fw%3Ard%231" in url                      # escaped, so it parses back correctly
    monkeypatch.setenv("DB_SSLMODE", "verify-full")
    assert database_url().endswith("sslmode=verify-full")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///explicit.db")
    assert database_url() == "sqlite:///explicit.db"
