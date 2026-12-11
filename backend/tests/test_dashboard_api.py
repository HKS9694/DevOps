import time
from datetime import timedelta

import pytest

from app import deps, main
from app import models as m
from tests.action_helpers import password_reset
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.oidc_helpers import FakeJwks, bearer, make_token, verifier

G = "cccccccc-0000-0000-0000-000000000001"


@pytest.fixture(autouse=True)
def idp(client):
    v = verifier(FakeJwks())
    main.app.dependency_overrides[deps.get_oidc] = lambda: v


def tok(sub, email, name="U", **kw):
    return make_token(sub=sub, email=email, name=name, **kw)


def staff(client, Session, *tenants, email="agent@it.example"):
    ids = [tenant_id_of(Session, t) for t in tenants]
    client.put(f"/admin/staff/{email}/tenants", json={"tenant_ids": ids}, headers=ADMIN)
    return make_token(sub="staff-1", email=email, name="Agent", roles=["it-staff"])


def post(Session, key):
    """A pending password-reset approval (named approver: boss@x.com)."""
    return password_reset(Session, key)


def two_tenants(client):
    """A and B each with admin@<T>.com / boss@x.com / emp@x.com; use API keys for setup."""
    return make_tenant(client, "A"), make_tenant(client, "B")


# ---- /actions/pending


def test_pending_hides_decided_expired_and_other_tenants(client, Session, provider):
    ka, kb = two_tenants(client)
    t1, t2 = post(Session, ka), post(Session, ka)
    post(Session, kb)
    client.post(f"/actions/{t1['approval_action_id']}/decision", json={"approve": False},
                headers=hdr(ka, "boss@x.com"))
    with Session() as db:
        db.get(m.ActionRequest, t2["approval_action_id"]).expires_at = m.now() - timedelta(minutes=1)
        db.commit()
    assert client.get("/actions/pending", headers=hdr(ka, "boss@x.com")).json() == []
    assert len(client.get("/actions/pending", headers=hdr(kb, "boss@x.com")).json()) == 1


def test_pending_works_for_bearer_and_not_for_staff(client, Session):
    key, _ = two_tenants(client)
    post(Session, key)
    assert len(client.get("/actions/pending", headers=bearer(tok("sb", "boss@x.com"))).json()) == 1
    s = staff(client, Session, "A", "B")
    assert client.get("/actions/pending",
                      headers=bearer(s, tenant_id_of(Session, "A"))).status_code == 403


# ---- /tenant/settings


# ---- staff access


# ---- API key rotation needs a recent login
def test_rotation_requires_recent_authentication_for_bearer_logins(client, Session):
    key, _ = two_tenants(client)
    now = int(time.time())
    admin = lambda **kw: tok("sa", "admin@A.com", **kw)  # noqa: E731
    stale = client.post("/tenant/api-key/rotate", headers=bearer(admin(auth_time=now - 3600)))
    assert stale.status_code == 401 and stale.json() == {"detail": "reauth_required"}
    assert client.post("/tenant/api-key/rotate", headers=bearer(admin())).status_code == 401  # no auth_time
    assert client.get("/me", headers=hdr(key, "admin@A.com")).status_code == 200   # key untouched
    ok = client.post("/tenant/api-key/rotate", headers=bearer(admin(auth_time=now - 30)))
    assert ok.status_code == 200 and ok.headers["Cache-Control"] == "no-store"
    assert client.get("/me", headers=hdr(key, "admin@A.com")).status_code == 401   # old key dead
    assert client.get("/me", headers=hdr(ok.json()["api_key"], "admin@A.com")).status_code == 200


def test_rotation_permissions_for_bearer_users_and_staff(client, Session):
    key, _ = two_tenants(client)
    now = int(time.time())
    assert client.post("/tenant/api-key/rotate", headers=bearer(
        tok("se", "emp@x.com", auth_time=now))).status_code == 403
    staff(client, Session, "A")
    assert client.post("/tenant/api-key/rotate", headers=bearer(
        make_token(sub="staff-1", email="agent@it.example", roles=["it-staff"], auth_time=now),
        tenant_id_of(Session, "A"))).status_code == 403
    assert client.get("/me", headers=hdr(key, "admin@A.com")).status_code == 200


def test_every_api_response_is_marked_no_store(client):
    key, _ = two_tenants(client)
    for r in (client.get("/me", headers=hdr(key, "emp@x.com")), client.get("/me")):
        assert r.headers["Cache-Control"] == "no-store"
