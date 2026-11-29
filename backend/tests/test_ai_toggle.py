from sqlalchemy import select

from app import models as m
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of


def test_default_off_and_requires_admin_token(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    with Session() as db:
        assert db.get(m.Tenant, tid).ai_enabled is False
    assert client.put(f"/admin/tenants/{tid}/ai", json={"enabled": True}).status_code == 401
    assert client.put(f"/admin/tenants/{tid}/ai", json={"enabled": True},
                      headers={"X-Admin-Token": "nope"}).status_code == 401
    with Session() as db:
        assert db.get(m.Tenant, tid).ai_enabled is False


def test_tenant_api_key_cannot_flip_the_consent_switch(client, Session):
    key = make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    r = client.put(f"/admin/tenants/{tid}/ai", json={"enabled": True}, headers=hdr(key, "admin@A.com"))
    assert r.status_code == 401  # even a tenant admin cannot consent on the platform's behalf


def test_enable_disable_is_audited_and_idempotent(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    assert client.put(f"/admin/tenants/{tid}/ai", json={"enabled": True},
                      headers=ADMIN).json() == {"tenant_id": tid, "ai_enabled": True}
    client.put(f"/admin/tenants/{tid}/ai", json={"enabled": True}, headers=ADMIN)  # no-op
    client.put(f"/admin/tenants/{tid}/ai", json={"enabled": False}, headers=ADMIN)
    with Session() as db:
        events = [a.event for a in db.scalars(select(m.AuditLog)) if a.event.startswith("tenant.ai")]
        assert events == ["tenant.ai_enabled", "tenant.ai_disabled"]


def test_toggle_is_per_tenant_and_unknown_tenant_404(client, Session):
    make_tenant(client, "A")
    make_tenant(client, "B")
    a, b = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    client.put(f"/admin/tenants/{a}/ai", json={"enabled": True}, headers=ADMIN)
    with Session() as db:
        assert db.get(m.Tenant, a).ai_enabled is True
        assert db.get(m.Tenant, b).ai_enabled is False
    assert client.put("/admin/tenants/999/ai", json={"enabled": True},
                      headers=ADMIN).status_code == 404
