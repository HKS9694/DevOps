import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import main
from app.db import Base, make_engine
from app.integrations import FakeIdentityProvider


@pytest.fixture()
def provider():
    return FakeIdentityProvider()


@pytest.fixture()
def Session():
    engine = make_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture()
def client(Session, provider):
    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[main.get_db] = _db
    main.app.dependency_overrides[main.get_provider] = lambda: provider
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


ADMIN = {"X-Admin-Token": "test-admin-token"}


@pytest.fixture(autouse=True)
def _admin_token(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "test-admin-token")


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
