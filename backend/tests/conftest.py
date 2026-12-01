import os

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import main
from app.db import Base, make_engine
from app.integrations import FakeIdentityProvider


@pytest.fixture()
def provider():
    return FakeIdentityProvider()


_PG = {}


def _pg_engine(url):
    if "engine" not in _PG:
        engine = make_engine(url)
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        _PG["engine"] = engine
    return _PG["engine"]


@pytest.fixture()
def Session():
    """In-memory SQLite by default. With TEST_DATABASE_URL set (a throwaway PostgreSQL database), the same
    tests run against PostgreSQL: `TEST_DATABASE_URL=postgresql+psycopg2://... pytest`. Never point it at real data:
    every test drops and recreates all tables."""
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        engine = make_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        yield sessionmaker(bind=engine, expire_on_commit=False)
        return
    engine = _pg_engine(url)
    from sqlalchemy import text
    names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    with engine.begin() as conn:
        # Some tests leave sessions open; their locks would block the reset, so end any stale connections first.
        conn.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                          "WHERE datname = current_database() AND pid <> pg_backend_pid()"))
    engine.dispose()
    with engine.begin() as conn:                      # fast reset between tests, ids restart like a fresh database
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    yield sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture()
def client(Session, provider):
    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[main.get_db] = _db
    main.app.dependency_overrides[main.get_provider_factory] = lambda: (lambda db, tid: provider)
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


ADMIN = {"X-Admin-Token": "test-admin-token"}


@pytest.fixture(autouse=True)
def _admin_token(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setenv("BOT_SERVICE_TOKEN", "test-bot-token")
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())


def make_tenant(client, name):
    r = client.post("/admin/tenants", json={"name": name, "admin_email": f"admin@{name}.com"},
                    headers=ADMIN)
    key = r.json()["api_key"]
    h = {"X-API-Key": key}
    client.post("/users", json={"email": "boss@x.com", "name": "Boss"}, headers=h)
    client.post("/users", json={"email": "emp@x.com", "name": "Emp",
                                "manager_email": "boss@x.com"}, headers=h)
    return key


def hdr(key, email):
    return {"X-API-Key": key, "X-User-Email": email}


BOT = {"X-Bot-Token": "test-bot-token"}


def register_workspace(client, tenant_id, team_id, token="xoxb-secret"):
    r = client.post("/admin/slack-workspaces", headers=ADMIN,
                    json={"tenant_id": tenant_id, "team_id": team_id, "bot_token": token})
    assert r.status_code == 201, r.text
    return r.json()


def tenant_id_of(Session, name):
    from sqlalchemy import select

    from app import models as m
    with Session() as db:
        return db.scalar(select(m.Tenant.id).join(m.User, m.User.tenant_id == m.Tenant.id)
                         .where(m.User.email == f"admin@{name}.com".lower()))
