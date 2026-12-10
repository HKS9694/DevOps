import json

import pytest
from sqlalchemy import select

from app import models as m
from app.security_core import findings as F
from app.security_core import scoring
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.test_leaks_scan import ADOBE, SPAM, env  # noqa: F401  (fixture)


class T:
    def __init__(self, client, Session, name="A", plan="pro"):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if plan:
            client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")

    def add(self, module="keys", severity="high", key=None, title="A finding", status=None):
        with self.Session() as db:
            f, _ = F.upsert_finding(db, self.tid, module, key or f"{module}-{severity}-{title}", severity, title, "because", "do this")
            if status:
                f.status = status
            db.commit()
            return f.id

    def get(self, path, **params):
        return self.client.get(path, params=params, headers=self.admin)


@pytest.fixture()
def t(client, Session):
    return T(client, Session)


# ---- findings
def test_findings_list_worst_first_with_filters_paging_and_a_total(t):
    t.add(severity="low", title="low one")
    t.add(severity="critical", title="critical one")
    t.add(severity="high", module="backups", title="high one")
    t.add(severity="medium", title="fixed one", status="fixed")
    r = t.get("/security/findings")
    assert [f["title"] for f in r.json()] == ["critical one", "high one", "low one"] and r.headers["X-Total-Count"] == "3"
    assert set(r.json()[0]) == {"id", "module", "severity", "title", "why", "fix", "status", "can_fix", "first_seen", "last_seen"}
    assert [f["title"] for f in t.get("/security/findings", module="backups").json()] == ["high one"]
    assert [f["title"] for f in t.get("/security/findings", severity="low").json()] == ["low one"]
    assert [f["title"] for f in t.get("/security/findings", status="fixed").json()] == ["fixed one"]
    assert [f["title"] for f in t.get("/security/findings", limit=1, offset=1).json()] == ["high one"]


@pytest.mark.parametrize("bad", [{"module": "magic"}, {"severity": "x"}, {"status": "x"}, {"limit": 0}, {"limit": 500}, {"offset": -1}])
def test_findings_validate_their_filters(t, bad):
    assert t.get("/security/findings", **bad).status_code == 422


def test_only_findings_of_modules_the_plan_includes_are_visible(client, Session):
    s = T(client, Session, "S", plan="starter")
    s.add(module="leaks", title="visible")
    s.add(module="backups", title="hidden (not in the plan)")
    assert [f["title"] for f in s.get("/security/findings").json()] == ["visible"]
    assert s.client.post(f"/security/findings/{s.add(module='backups', key='x2', title='y')}/status", json={"status": "fixed"}, headers=s.admin).status_code == 404


# ---- status
def test_status_changes_are_audited_validated_and_isolated(client, Session):
    a, b = T(client, Session, "A"), T(client, Session, "B")
    fid = a.add()
    r = client.post(f"/security/findings/{fid}/status", json={"status": "acknowledged"}, headers=a.admin)
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    assert client.post(f"/security/findings/{fid}/status", json={"status": "deleted"}, headers=a.admin).status_code == 422
    assert client.post(f"/security/findings/{fid}/status", json={"status": "fixed", "x": 1}, headers=a.admin).status_code == 422
    assert client.post(f"/security/findings/{fid}/status", json={"status": "fixed"}, headers=b.admin).status_code == 404       # not B's finding
    assert client.post("/security/findings/9999/status", json={"status": "fixed"}, headers=a.admin).status_code == 404
    with Session() as db:
        assert db.get(m.SecurityFinding, fid).status == "acknowledged"
        ev = [(x.actor, x.detail) for x in db.scalars(select(m.AuditLog)) if x.event == "security.finding_status"]
    assert ev == [("admin@a.com", "keys high: open->acknowledged")]


# ---- fix (always through approval)
def test_fix_asks_the_manager_to_approve_and_changes_nothing_itself(env, client):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    env.client.put(f"/admin/tenants/{env.tid}/plan", json={"plan": "pro"}, headers=ADMIN)
    f = client.get("/security/findings", params={"module": "leaks"}, headers=env.admin).json()[0]
    assert f["can_fix"] is True
    r = client.post(f"/security/findings/{f['id']}/fix", headers=env.admin)
    assert r.status_code == 201 and r.json()["status"] == "waiting_approval"
    with env.Session() as db:
        a = db.get(m.ActionRequest, r.json()["action_id"])
        users = {u.id: u.email for u in db.scalars(select(m.User))}
        assert (a.action_type, a.status, users[a.approver_id], users[a.target_user_id]) == ("password_reset", "pending", "boss@x.com", env.jane)
        assert json.loads(a.params)["reason"] == "leak_alert"
        mail = [n for n in db.scalars(select(m.OutboundMessage)) if n.event == "approval_requested" and n.action_id == a.id]
        assert len(mail) == 1 and users[mail[0].user_id] == "boss@x.com" and a.ticket_id is None and "Password reset for" in a.summary
        assert db.scalars(select(m.Ticket)).all() == [] and db.scalars(select(m.Notification)).all() == []
        assert "security.fix_requested" in [x.event for x in db.scalars(select(m.AuditLog))]
    # the person who asked cannot approve it themselves, and asking twice is refused
    assert client.post(f"/security/findings/{f['id']}/fix", headers=env.admin).status_code == 409


def test_fix_is_refused_where_there_is_no_automatic_fix_or_no_manager_or_nothing_to_act_on(env, client):  # noqa: F811
    env.src.by_email[env.jane] = [SPAM]                                  # an email-only breach: nothing to reset
    lone = env.user("lone", manager=None)
    env.src.by_email[lone] = [ADOBE]
    env.scan()
    env.client.put(f"/admin/tenants/{env.tid}/plan", json={"plan": "pro"}, headers=ADMIN)
    fs = {f["title"]: f for f in client.get("/security/findings", params={"module": "leaks"}, headers=env.admin).json()}
    spam = next(f for t_, f in fs.items() if "SpamList" in t_)
    adobe_lone = next(f for t_, f in fs.items() if lone in t_)
    assert spam["can_fix"] is False and client.post(f"/security/findings/{spam['id']}/fix", headers=env.admin).status_code == 409
    r = client.post(f"/security/findings/{adobe_lone['id']}/fix", headers=env.admin)
    assert r.status_code == 409 and "manager" in r.json()["detail"]
    with env.Session() as db:
        assert db.scalars(select(m.ActionRequest)).all() == []         # nothing was created
        assert db.scalars(select(m.Ticket)).all() == [] and db.scalars(select(m.OutboundMessage)).all() == []
    client.post(f"/security/findings/{adobe_lone['id']}/status", json={"status": "fixed"}, headers=env.admin)
    assert client.post(f"/security/findings/{adobe_lone['id']}/fix", headers=env.admin).status_code == 409


def test_fix_cannot_reach_other_tenants_findings(env, client, Session):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    env.client.put(f"/admin/tenants/{env.tid}/plan", json={"plan": "pro"}, headers=ADMIN)
    fid = client.get("/security/findings", headers=env.admin).json()[0]["id"]
    other = T(client, Session, "B")
    assert client.post(f"/security/findings/{fid}/fix", headers=other.admin).status_code == 404
    with Session() as db:
        assert db.scalars(select(m.ActionRequest)).all() == []


# ---- risk and scans
def test_risk_score_breakdown_formula_and_history(t, client):
    t.add(severity="critical", module="keys")
    t.add(severity="low", module="cloud", title="l")
    r = t.get("/security/risk").json()
    assert r["score"] == 74 and r["breakdown"]["keys"]["points"] == 25 and "critical 25" in r["formula"] and "not a certification" in r["note"].lower()
    assert r["modules"] == ["leaks", "cloud", "shadow_ai", "keys", "backups", "agent_firewall"]       # modules that produce findings
    with t.Session() as db:
        scoring.record(db, t.tid)
        db.commit()
    h = t.get("/security/risk/history").json()
    assert [x["score"] for x in h] == [74] and h[0]["breakdown"]["keys"]["open"] == 1
    assert t.get("/security/risk/history", limit=0).status_code == 422 and t.get("/security/risk/history", limit=400).status_code == 422


def test_scans_list_is_filtered_and_scoped(client, Session):
    a, b = T(client, Session, "A"), T(client, Session, "B")
    with Session() as db:
        db.add_all([m.SecurityScan(tenant_id=a.tid, module="leaks", status="done"), m.SecurityScan(tenant_id=a.tid, module="cloud", status="failed", reason="timeout"),
                    m.SecurityScan(tenant_id=b.tid, module="leaks", status="done")])
        db.commit()
    assert {s["module"] for s in a.get("/security/scans").json()} == {"leaks", "cloud"}
    assert [s["status"] for s in a.get("/security/scans", module="cloud").json()] == ["failed"]
    assert len(b.get("/security/scans").json()) == 1
    assert a.get("/security/scans", module="x").status_code == 422 and a.get("/security/scans", limit=0).status_code == 422


# ---- permissions and isolation
def test_permissions_and_module_gate_on_every_endpoint(client, Session):
    t = T(client, Session, "A")
    none = T(client, Session, "N", plan=None)                                        # free plan, no module
    fid = t.add()
    calls = [lambda h: client.get("/security/findings", headers=h), lambda h: client.post(f"/security/findings/{fid}/status", json={"status": "fixed"}, headers=h),
             lambda h: client.post(f"/security/findings/{fid}/fix", headers=h), lambda h: client.get("/security/risk", headers=h),
             lambda h: client.get("/security/risk/history", headers=h), lambda h: client.get("/security/scans", headers=h)]
    for call in calls:
        assert call(t.emp).status_code == 403
        assert call(none.admin).status_code == 403
        assert call({"X-API-Key": "bad"}).status_code in (401, 403, 422)
    with Session() as db:
        assert db.get(m.SecurityFinding, fid).status == "open"


def test_tenants_only_ever_see_their_own_findings_score_and_history(client, Session):
    a, b = T(client, Session, "A"), T(client, Session, "B")
    a.add(severity="critical", title="A only")
    assert b.get("/security/findings").json() == [] and b.get("/security/risk").json()["score"] == 100
    assert b.get("/security/risk/history").json() == []


def test_every_module_offered_as_a_filter_is_accepted_by_the_findings_endpoint(t):
    for mod in t.get("/security/risk").json()["modules"]:
        assert t.get("/security/findings", module=mod).status_code == 200, mod
    s = T(t.client, t.Session, "S", plan="starter")                          # starter has the readiness module, which has no findings
    assert s.get("/security/risk").json()["modules"] == ["leaks"]
    assert s.get("/security/findings", module="compliance").status_code == 422
