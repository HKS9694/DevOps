from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app import models as m
from app.agents import findings as AF
from app.security_core.daily import run_daily
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.test_agents_gateway import T as GwT


class A:
    def __init__(self, client, Session, name="A", plan="pro"):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if plan:
            client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)
        self.admin, self.emp, self.boss = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com"), hdr(self.key, "boss@x.com")

    def tool(self, name, risk="low", rule="allow", **kw):
        return self.client.put(f"/security/agents/tools/{name}", json={"risk": risk, "rule": rule, **kw}, headers=self.admin)

    def agent(self, name="Helpdesk assistant", approver="boss@x.com"):
        r = self.client.post("/security/agents", json={"name": name, "approver_email": approver}, headers=self.admin)
        assert r.status_code == 201, r.text
        return r.json()

    def ask(self, token, tool, **kw):
        return self.client.post("/agent/v1/authorize", json={"tool": tool, **kw}, headers={"X-Agent-Token": token})


@pytest.fixture()
def a(client, Session):
    return A(client, Session)


def test_agent_lifecycle_token_shown_once_hashed_rotate_and_disable(a, Session):
    r = a.agent()
    assert r["token"].startswith("agt_") and r["approver"]["email"] == "boss@x.com" and r["approver_ok"] is True
    listed = a.client.get("/security/agents", headers=a.admin).json()
    assert len(listed) == 1 and "token" not in listed[0]
    with Session() as db:
        assert r["token"] not in db.scalar(select(m.AiAgent.token_hash))
    a.tool("search_kb")
    assert a.ask(r["token"], "search_kb").json()["decision"] == "allow"
    new = a.client.post(f"/security/agents/{r['id']}/token", headers=a.admin).json()["token"]
    assert a.ask(r["token"], "search_kb").status_code == 401 and a.ask(new, "search_kb").status_code == 200
    assert a.client.put(f"/security/agents/{r['id']}", json={"status": "disabled", "approver_email": "boss@x.com"}, headers=a.admin).json()["status"] == "disabled"
    assert a.ask(new, "search_kb").status_code == 401
    assert a.client.post("/security/agents", json={"name": "Helpdesk assistant"}, headers=a.admin).status_code == 409
    assert a.client.post("/security/agents", json={"name": "x", "approver_email": "nobody@evil.com"}, headers=a.admin).status_code == 422
    assert a.client.post("/security/agents", json={"name": " "}, headers=a.admin).status_code == 422
    with Session() as db:
        ev = {x.event for x in db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == a.tid))}
        assert {"agent.created", "agent.token_rotated", "agent.disabled", "agent.tool_rule_changed"} <= ev
        assert not any(r["token"] in (x.detail or "") or new in (x.detail or "") for x in db.scalars(select(m.AuditLog)))


def test_agent_count_is_capped(a, monkeypatch):
    from app.agents import service
    monkeypatch.setattr(service, "MAX_AGENTS", 2)
    a.agent("one")
    a.agent("two")
    assert a.client.post("/security/agents", json={"name": "three"}, headers=a.admin).status_code == 409


def test_tool_rules_validated_listed_and_removed(a):
    assert a.tool("delete_user", "critical", "block").json()["effective_rule"] == "block"
    assert a.tool("send_bulk_email", "high", "approve", per_hour=5).json()["per_hour"] == 5
    assert a.tool("delete_everything", "critical", "allow").status_code == 422                       # high and critical can never be plain allow
    assert a.tool("pay", "high", "allow").status_code == 422
    for bad in ("Delete_User", "x y", "1abc", "a" * 65):
        assert a.tool(bad).status_code == 422, bad
    assert a.tool("t1", "urgent", "allow").status_code == 422 and a.tool("t1", "low", "maybe").status_code == 422
    assert a.tool("t1", "low", "allow", per_hour=0).status_code == 422
    assert a.client.put("/security/agents/tools/t1", json={"risk": "low", "rule": "allow", "x": 1}, headers=a.admin).status_code == 422
    r = a.client.get("/security/agents/tools", headers=a.admin).json()
    assert [t["name"] for t in r["tools"]] == ["delete_user", "send_bulk_email"] and any(s["name"] == "make_payment" for s in r["suggested"])
    assert a.client.delete("/security/agents/tools/delete_user", headers=a.admin).status_code == 200
    assert a.client.delete("/security/agents/tools/delete_user", headers=a.admin).status_code == 404


def test_removing_a_rule_makes_the_tool_blocked_again(a):
    tok = a.agent()["token"]
    a.tool("search_kb")
    assert a.ask(tok, "search_kb").json()["decision"] == "allow"
    a.client.delete("/security/agents/tools/search_kb", headers=a.admin)
    assert a.ask(tok, "search_kb").json()["reason"] == "unknown_tool"


def test_action_log_and_summary_with_filters(a):
    tok = a.agent()["token"]
    a.tool("search_kb")
    a.tool("delete_user", "critical", "block")
    a.tool("send_bulk_email", "high", "approve")
    for tool in ("search_kb", "delete_user", "delete_user", "send_bulk_email", "mystery"):
        a.ask(tok, tool, summary="note for " + tool, untrusted_input=tool == "delete_user")
    r = a.client.get("/security/agents/actions", headers=a.admin)
    assert r.headers["X-Total-Count"] == "5" and r.json()[0]["tool"] == "mystery" and r.json()[0]["agent"] == "Helpdesk assistant"
    assert {x["tool"] for x in a.client.get("/security/agents/actions", params={"decision": "deny"}, headers=a.admin).json()} == {"delete_user", "mystery"}
    assert [x["tool"] for x in a.client.get("/security/agents/actions", params={"tool": "search_kb"}, headers=a.admin).json()] == ["search_kb"]
    s = a.client.get("/security/agents/summary", headers=a.admin).json()
    assert s == {"agents": 1, "week": {"requests": 5, "allowed": 1, "blocked": 3, "sent_for_approval": 1}, "waiting_for_approval": 1}
    for p in ({"decision": "x"}, {"limit": 0}, {"offset": -1}, {"tool": "x" * 65}):
        assert a.client.get("/security/agents/actions", params=p, headers=a.admin).status_code == 422
    assert a.client.get("/security/agents", headers=a.admin).json()[0]["week"] == {"allow": 1, "deny": 3, "pending_approval": 1}


def test_findings_are_aggregated_per_agent_tool_and_reason_and_close_by_themselves(a, Session):
    tok = a.agent()["token"]
    a.tool("delete_user", "critical", "block")
    for _ in range(4):
        a.ask(tok, "delete_user")
    for _ in range(2):
        a.ask(tok, "mystery")
    with Session() as db:
        new = AF.sync(db, a.tid)
        db.commit()
    assert len(new) == 2
    with Session() as db:
        rows = {f.dedupe_key.split(":", 2)[2]: f for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.module == "agent_firewall"))}
        assert rows["delete_user:blocked_by_rule"].severity == "high" and "4 times" in rows["delete_user:blocked_by_rule"].title
        assert rows["mystery:unknown_tool"].severity == "medium"
        assert AF.sync(db, a.tid) == []
        AF.sync(db, a.tid, now=m.now() + timedelta(days=8))
        db.commit()
        assert {f.status for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.module == "agent_firewall"))} == {"fixed"}


def test_a_stuck_approval_becomes_a_finding(a, Session):
    tok = a.agent()["token"]
    a.tool("send_bulk_email", "high", "approve")
    a.ask(tok, "send_bulk_email")
    with Session() as db:
        db.execute(update(m.ActionRequest).values(created_at=m.now() - timedelta(hours=13)))
        db.commit()
        assert [f.dedupe_key for f in AF.sync(db, a.tid)] == ["agent:pending"]


def test_the_daily_job_syncs_only_for_plans_with_the_module(a, client, Session):
    free = A(client, Session, "Free", plan="free")
    tok = a.agent()["token"]
    a.ask(tok, "mystery")
    with Session() as db:
        db.add(m.AgentAction(tenant_id=free.tid, agent_id=1, tool="x", decision="deny", reason="unknown_tool"))
        db.commit()
        run_daily(db, None)
        keys = {(f.tenant_id) for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.module == "agent_firewall"))}
    assert keys == {a.tid}


def test_retention_purges_old_log_rows_and_their_approval_links(a, Session):
    tok = a.agent()["token"]
    a.tool("send_bulk_email", "high", "approve")
    a.tool("search_kb")
    a.ask(tok, "send_bulk_email")
    a.ask(tok, "search_kb")
    with Session() as db:
        old = db.scalar(select(m.AgentAction).where(m.AgentAction.tool == "send_bulk_email"))
        from sqlalchemy import update as upd
        db.execute(upd(m.AgentAction).where(m.AgentAction.id == old.id).values(created_at=m.now() - timedelta(days=181)))
        db.commit()
        assert AF.purge(db) == 1
        assert [x.tool for x in db.scalars(select(m.AgentAction))] == ["search_kb"] and db.scalars(select(m.AgentApproval)).all() == []


def test_permissions_and_plan_gate_on_every_admin_endpoint(a, client, Session):
    free = A(client, Session, "Free", plan="free")
    calls = [("get", "/security/agents", {}), ("post", "/security/agents", {"json": {"name": "x"}}), ("put", "/security/agents/1", {"json": {"status": "active"}}),
             ("post", "/security/agents/1/token", {}), ("get", "/security/agents/tools", {}), ("put", "/security/agents/tools/x", {"json": {"risk": "low", "rule": "allow"}}),
             ("delete", "/security/agents/tools/x", {}), ("get", "/security/agents/actions", {}), ("get", "/security/agents/summary", {})]
    for method, p, kw in calls:
        assert getattr(client, method)(p, headers=a.emp, **kw).status_code == 403, p
        assert getattr(client, method)(p, **kw).status_code in (401, 403), p
        assert getattr(client, method)(p, headers=free.admin, **kw).status_code == 403, p


def test_tenant_isolation_on_every_admin_endpoint(a, client, Session):
    mine = a.agent()
    a.tool("search_kb")
    a.ask(mine["token"], "search_kb")
    other = A(client, Session, "B")
    assert client.get("/security/agents", headers=other.admin).json() == []
    assert client.get("/security/agents/tools", headers=other.admin).json()["tools"] == []
    assert client.get("/security/agents/actions", headers=other.admin).json() == []
    assert client.get("/security/agents/summary", headers=other.admin).json()["week"]["requests"] == 0
    assert client.put(f"/security/agents/{mine['id']}", json={"status": "disabled"}, headers=other.admin).status_code == 404
    assert client.post(f"/security/agents/{mine['id']}/token", headers=other.admin).status_code == 404
    assert client.delete("/security/agents/tools/search_kb", headers=other.admin).status_code == 404
    assert client.get("/security/agents/actions", params={"agent_id": mine["id"]}, headers=other.admin).json() == []
    assert other.tool("search_kb", "high", "approve").status_code == 200
    assert client.get("/security/agents/tools", headers=a.admin).json()["tools"][0]["risk"] == "low"
    assert GwT is not None
