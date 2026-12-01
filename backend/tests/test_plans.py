import pytest
from sqlalchemy import select

from app import models as m
from app.security_core import plans
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

_n = iter(range(10_000))


def tenant(plan="free", **flags):
    return m.Tenant(name="t", api_key_hash=f"h{next(_n)}", plan=plan, **flags)


@pytest.mark.parametrize("plan,expected", [
    ("free", []), ("starter", ["leaks", "compliance"]), ("pro", list(plans.ALL)), ("msp", list(plans.ALL))])
def test_each_plan_includes_the_agreed_modules(plan, expected):
    assert plans.enabled_modules(tenant(plan)) == expected


def test_explicit_switches_still_turn_a_module_on_for_any_plan():
    t = tenant("free", watchdog_enabled=True, leak_alerts_enabled=True)
    assert plans.enabled_modules(t) == ["leaks", "cloud"]
    assert plans.module_enabled(tenant("starter", watchdog_enabled=True), "cloud")


def test_switching_an_override_off_does_not_remove_what_the_plan_includes():
    assert plans.module_enabled(tenant("pro", watchdog_enabled=False), "cloud")


def test_unknown_module_or_plan_fails_safe():
    with pytest.raises(ValueError):
        plans.module_enabled(tenant("pro"), "magic")
    assert plans.enabled_modules(tenant("platinum")) == []              # an unknown plan includes nothing


def test_the_sql_condition_matches_the_python_rule_for_every_plan_and_module(Session):
    with Session() as db:
        rows = [tenant(p, **({"watchdog_enabled": True} if i % 2 else {})) for i, p in enumerate(plans.PLANS * 2)]
        db.add_all(rows)
        db.commit()
        for module in plans.ALL:
            by_sql = {t.id for t in db.scalars(select(m.Tenant).where(plans.enabled_clause(module)))}
            by_py = {t.id for t in db.scalars(select(m.Tenant)) if plans.module_enabled(t, module)}
            assert by_sql == by_py, module


class Env:
    def __init__(self, client, Session, name="A"):
        self.client = client
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")

    def set_plan(self, plan):
        return self.client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)


def test_admin_sets_a_plan_with_the_token_and_it_is_audited(client, Session):
    e = Env(client, Session)
    assert client.get(f"/admin/tenants/{e.tid}/plan", headers=ADMIN).json()["plan"] == "free"
    r = e.set_plan("starter").json()
    assert r["plan"] == "starter" and r["enabled_modules"] == ["leaks", "compliance"]
    e.set_plan("starter")
    with Session() as db:
        ev = [(a.event, a.detail) for a in db.scalars(select(m.AuditLog)) if a.event == "tenant.plan_changed"]
    assert ev == [("tenant.plan_changed", "free->starter")]


def test_plan_endpoint_validation_and_credentials(client, Session):
    e = Env(client, Session)
    assert e.set_plan("platinum").status_code == 422
    assert client.put(f"/admin/tenants/{e.tid}/plan", json={"plan": "pro", "x": 1}, headers=ADMIN).status_code == 422
    assert client.put(f"/admin/tenants/{e.tid}/plan", json={"plan": "pro"}).status_code == 401
    assert client.put("/admin/tenants/9999/plan", json={"plan": "pro"}, headers=ADMIN).status_code == 404
    assert client.get("/admin/tenants/9999/plan", headers=ADMIN).status_code == 404
    assert client.put(f"/admin/tenants/{e.tid}/plan", json={"plan": "pro"}, headers=e.admin).status_code in (401, 403, 422)   # a company cannot pick its own plan


def test_a_company_sees_its_own_plan_only(client, Session):
    a, b = Env(client, Session, "A"), Env(client, Session, "B")
    a.set_plan("pro")
    assert client.get("/security/plan", headers=a.emp).json()["plan"] == "pro"            # any signed-in user may read it
    assert client.get("/security/plan", headers=b.admin).json()["plan"] == "free"
    assert client.get("/security/plan", headers={"X-API-Key": "bad"}).status_code in (401, 403, 422)


def test_the_module_pages_follow_the_plan(client, Session):
    e = Env(client, Session)
    paths = {"leaks": "/security/domains", "cloud": "/security/aws", "compliance": "/compliance/pack"}
    status = lambda: {k: client.get(p, headers=e.admin).status_code for k, p in paths.items()}  # noqa: E731
    assert status() == {"leaks": 403, "cloud": 403, "compliance": 403}                    # free
    e.set_plan("starter")
    assert status() == {"leaks": 200, "cloud": 403, "compliance": 200}
    e.set_plan("pro")
    assert status() == {"leaks": 200, "cloud": 200, "compliance": 200}
    e.set_plan("free")
    assert status() == {"leaks": 403, "cloud": 403, "compliance": 403}


def test_an_explicit_switch_still_unlocks_one_module_on_a_free_plan(client, Session):
    e = Env(client, Session)
    client.put(f"/admin/tenants/{e.tid}/watchdog", json={"enabled": True}, headers=ADMIN)
    assert client.get("/security/aws", headers=e.admin).status_code == 200
    assert client.get("/security/domains", headers=e.admin).status_code == 403


def test_employees_never_get_module_pages_whatever_the_plan(client, Session):
    e = Env(client, Session)
    e.set_plan("pro")
    for p in ("/security/domains", "/security/aws", "/compliance/pack"):
        assert client.get(p, headers=e.emp).status_code == 403
