"""A suspended company is refused on every path that turns a credential into a company, its scheduled jobs are skipped, and resuming
restores everything untouched. The owner's own admin-token calls still work on a suspended company (they must, to resume it)."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.security_core import daily
from app.security_core.plans import enabled_clause, enabled_modules, module_enabled
from app.tenant_status import active_clause, is_active
from tests.conftest import ADMIN, make_tenant, tenant_id_of
from tests.oidc_helpers import FakeJwks, bearer, make_token, verifier
from tests.test_agents_gateway import T as AgentRig
from tests.test_shadow_ai_api import T as ShadowRig

REASON = "account_suspended"


def set_status(Session, tid, status):
    with Session() as db:
        t = db.get(m.Tenant, tid)
        t.status = status
        t.suspended_at = m.now() if status == "suspended" else None
        t.suspended_reason = "test" if status == "suspended" else None
        db.commit()


@pytest.fixture()
def idp(client):
    v = verifier(FakeJwks())
    main.app.dependency_overrides[deps.get_oidc] = lambda: v
    return v


def refused(r):
    assert r.status_code == 403, (r.status_code, r.text)
    assert REASON in r.text
    return True


# ---------------------------------------------------------------- credentials


def test_current_tenant_endpoints_refuse_a_suspended_company(client, Session):
    key = make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    set_status(Session, tid, "suspended")
    r = client.post("/users", json={"email": "n@x.com", "name": "N"}, headers={"X-API-Key": key})
    assert refused(r)


def test_login_token_refused_then_restored(client, Session, idp):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    tok = make_token()
    assert client.get("/me", headers=bearer(tok)).status_code == 200
    set_status(Session, tid, "suspended")
    assert refused(client.get("/me", headers=bearer(tok)))
    set_status(Session, tid, "active")
    assert client.get("/me", headers=bearer(tok)).status_code == 200


def test_extension_token_refused_then_restored(client, Session):
    t = ShadowRig(client, Session)
    t.policy()
    tok, _ = t.token()
    assert client.get("/extension/policy", headers=t.ext(tok)).status_code == 200
    set_status(Session, t.tid, "suspended")
    assert refused(client.get("/extension/policy", headers=t.ext(tok))) and refused(t.event(tok))
    set_status(Session, t.tid, "active")
    assert client.get("/extension/policy", headers=t.ext(tok)).status_code == 200


def test_agent_token_refused_then_restored(client, Session):
    t = AgentRig(client, Session)
    assert t.ask("search_kb").status_code == 200
    set_status(Session, t.tid, "suspended")
    assert refused(t.ask("search_kb"))
    set_status(Session, t.tid, "active")
    assert t.ask("search_kb").status_code == 200


# ---------------------------------------------------------------- modules and jobs
def test_a_suspended_company_has_no_modules_and_is_not_selected_by_any_job(client, Session):
    make_tenant(client, "A")
    make_tenant(client, "B")
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    for tid in (ta, tb):
        client.put(f"/admin/tenants/{tid}/plan", json={"plan": "pro"}, headers=ADMIN)
    set_status(Session, ta, "suspended")
    with Session() as db:
        a, b = db.get(m.Tenant, ta), db.get(m.Tenant, tb)
        assert not is_active(a) and is_active(b) and not is_active(None)
        assert enabled_modules(a) == [] and "cloud" in enabled_modules(b) and not module_enabled(a, "cloud")
        for module in ("leaks", "cloud", "compliance"):
            assert db.scalars(select(m.Tenant.id).where(enabled_clause(module)).order_by(m.Tenant.id)).all() == [tb]
        assert db.scalars(select(m.Tenant.id).where(active_clause())).all() == [tb]
        out = daily.run_daily(db, None)
        assert out["tenants"] == 1                                                               # only the active company is processed


def test_the_scan_schedule_tick_skips_a_suspended_company(client, Session):
    from app import crypto
    from app.cloud import schedule as sch
    from app.cloud import scheduler
    for name in ("A", "B"):
        make_tenant(client, name)
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    with Session() as db:
        for tid in (ta, tb):
            t = db.get(m.Tenant, tid)
            t.plan = "pro"
            db.add(m.AwsConnection(tenant_id=tid, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/r",
                                   external_id_enc=crypto.encrypt("x"), status="connected"))
            db.flush()
            row = scheduler.set_schedule(db, tid, "security", sch.parse("daily", ["03:00"], None, None, None, timedelta(hours=6)), "t")
            row.next_run_at = m.now() - timedelta(minutes=5)
        db.commit()
    set_status(Session, ta, "suspended")
    queued = []
    with Session() as db:
        scheduler.tick(db, lambda tid, kinds, ids: queued.append(tid))
    assert queued == [tb]


# ---------------------------------------------------------------- the owner can still act
def test_admin_token_calls_still_work_on_a_suspended_company_so_it_can_be_resumed_or_inspected(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    set_status(Session, tid, "suspended")
    assert client.put(f"/admin/tenants/{tid}/plan", json={"plan": "starter"}, headers=ADMIN).status_code == 200
    assert client.get(f"/admin/tenants/{tid}/plan", headers=ADMIN).json()["plan"] == "starter"
