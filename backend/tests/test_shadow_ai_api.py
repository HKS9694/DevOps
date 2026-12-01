import pytest
from sqlalchemy import select

from app import models as m
from app.shadow_ai import catalog as C
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

POLICY = {"enabled": True, "confirm_notice": True, "default_action": "warn", "rule_actions": {"api_key": "block"},
          "keywords": ["Project Falcon"], "sites_disabled": [], "bulk_email_threshold": 5}


class T:
    def __init__(self, client, Session, name="A", plan="pro"):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if plan:
            client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")

    def policy(self, **over):
        return self.client.put("/security/shadow-ai/policy", json={**POLICY, **over}, headers=self.admin)

    def token(self, label="laptops"):
        r = self.client.post("/security/shadow-ai/tokens", json={"label": label}, headers=self.admin)
        assert r.status_code == 201, r.text
        return r.json()["token"], r.json()["id"]

    def ext(self, token):
        return {"X-Extension-Token": token}

    def event(self, token, **over):
        e = {"site": "chatgpt", "rule": "pan", "action": "blocked", "count": 1, **over}
        return self.client.post("/extension/events", json={"user_email": "emp@x.com", "events": [e]}, headers=self.ext(token))


@pytest.fixture()
def t(client, Session):
    return T(client, Session)


def test_policy_starts_off_and_extension_sees_nothing_until_notice_confirmed(t):
    p = t.client.get("/security/shadow-ai/policy", headers=t.admin).json()
    assert p["enabled"] is False and p["active"] is False and p["notice_text"]
    tok, _ = t.token()
    assert t.client.get("/extension/policy", headers=t.ext(tok)).json() == {"enabled": False, "poll_seconds": C.POLL_SECONDS}
    r = t.policy(confirm_notice=False)                       # turning on without the notice is refused
    assert r.status_code == 422
    assert t.policy().status_code == 200
    got = t.client.get("/extension/policy", headers=t.ext(tok)).json()
    assert got["enabled"] and got["rules"]["api_key"] == "block" and got["rules"]["pan"] == "warn" and got["keywords"] == ["Project Falcon"]
    assert {s["id"] for s in got["sites"]} == set(C.SITES)


def test_a_new_notice_version_makes_the_guard_inert_again(t, Session):
    t.policy()
    with Session() as db:
        p = db.scalar(select(m.ShadowAiPolicy).where(m.ShadowAiPolicy.tenant_id == t.tid))
        p.notice_version = "old"
        db.commit()
    tok, _ = t.token()
    assert t.client.get("/extension/policy", headers=t.ext(tok)).json()["enabled"] is False


def test_policy_validation(t):
    for bad in ({"default_action": "delete"}, {"rule_actions": {"nope": "warn"}}, {"rule_actions": {"pan": "x"}},
                {"sites_disabled": ["evil"]}, {"keywords": ["a"]}, {"keywords": ["x" * 65]}, {"bulk_email_threshold": 1},
                {"keywords": [f"word{i}" for i in range(51)]}):
        assert t.policy(**bad).status_code == 422, bad
    assert t.client.put("/security/shadow-ai/policy", json={**POLICY, "surprise": 1}, headers=t.admin).status_code == 422


def test_tokens_shown_once_hashed_revocable_and_capped(t, Session):
    tok, tid = t.token()
    assert tok.startswith("ext_")
    listed = t.client.get("/security/shadow-ai/tokens", headers=t.admin).json()
    assert len(listed) == 1 and "token" not in listed[0]
    with Session() as db:
        assert tok not in db.scalar(select(m.ExtensionToken.token_hash))
    t.policy()
    assert t.client.get("/extension/policy", headers=t.ext(tok)).status_code == 200
    assert t.client.delete(f"/security/shadow-ai/tokens/{tid}", headers=t.admin).json()["revoked"] is True
    assert t.client.get("/extension/policy", headers=t.ext(tok)).status_code == 401
    for i in range(20):
        assert t.client.post("/security/shadow-ai/tokens", json={"label": f"x{i}"}, headers=t.admin).status_code == 201
    assert t.client.post("/security/shadow-ai/tokens", json={"label": "one too many"}, headers=t.admin).status_code == 409
    assert t.client.post("/security/shadow-ai/tokens", json={"label": " "}, headers=t.admin).status_code == 422


def test_extension_credentials_required(t):
    for h in ({}, {"X-Extension-Token": "nope"}, {"X-Extension-Token": "ext_" + "a" * 40}, t.admin):
        assert t.client.get("/extension/policy", headers=h).status_code == 401
        assert t.client.post("/extension/events", json={"events": [{"site": "chatgpt", "rule": "pan", "action": "blocked"}]},
                             headers=h).status_code == 401


def test_admin_routes_need_admin_and_the_plan(t, client, Session):
    paths = [("get", "/security/shadow-ai/policy"), ("get", "/security/shadow-ai/tokens")]
    for method, p in paths:
        assert getattr(client, method)(p, headers=t.emp).status_code == 403
        assert getattr(client, method)(p).status_code in (401, 403)
    assert client.put("/security/shadow-ai/policy", json=POLICY, headers=t.emp).status_code == 403
    assert client.post("/security/shadow-ai/tokens", json={"label": "x"}, headers=t.emp).status_code == 403
    free = T(client, Session, "Free", plan="free")
    assert client.get("/security/shadow-ai/policy", headers=free.admin).status_code == 403


def test_events_store_only_site_rule_action_count_and_the_user_link(t, Session):
    t.policy()
    tok, _ = t.token()
    assert t.event(tok, count=3).json() == {"accepted": 1}
    with Session() as db:
        e = db.scalar(select(m.ShadowAiEvent))
        assert (e.site, e.rule, e.action, e.count, e.tenant_id) == ("chatgpt", "pan", "blocked", 3, t.tid)
        assert e.user_id is not None
        cols = {c.name for c in m.ShadowAiEvent.__table__.columns}
        assert cols == {"id", "tenant_id", "token_id", "user_id", "site", "rule", "action", "count", "created_at"}


@pytest.mark.parametrize("bad", [{"text": "my PAN is ABCDE1234F"}, {"site": "evil.com"}, {"rule": "free_text"},
                                 {"action": "exfiltrated"}, {"count": 0}, {"count": 1000}, {"rule": "site_use", "action": "blocked"}])
def test_events_reject_anything_unknown_and_store_nothing(t, Session, bad):
    t.policy()
    tok, _ = t.token()
    assert t.event(tok, **bad).status_code == 422
    with Session() as db:
        assert db.scalar(select(m.ShadowAiEvent)) is None


def test_events_refused_when_inert_or_site_disabled(t):
    tok, _ = t.token()
    assert t.event(tok).status_code == 422                       # not active yet
    t.policy(sites_disabled=["claude"])
    assert t.event(tok, site="claude").status_code == 422
    assert t.event(tok).status_code == 200


def test_site_use_is_stored_once_per_user_site_and_day(t, Session):
    t.policy()
    tok, _ = t.token()
    for _ in range(3):
        assert t.event(tok, rule="site_use", action="seen").status_code == 200
    with Session() as db:
        assert len(db.scalars(select(m.ShadowAiEvent).where(m.ShadowAiEvent.rule == "site_use")).all()) == 1


def test_unknown_user_email_is_not_stored_and_batches_are_capped(t, Session):
    t.policy()
    tok, _ = t.token()
    r = t.client.post("/extension/events", json={"user_email": "stranger@evil.com", "events": [
        {"site": "chatgpt", "rule": "pan", "action": "warned"}]}, headers=t.ext(tok))
    assert r.status_code == 200
    with Session() as db:
        assert db.scalar(select(m.ShadowAiEvent.user_id)) is None
    big = {"events": [{"site": "chatgpt", "rule": "pan", "action": "warned"}] * 101}
    assert t.client.post("/extension/events", json=big, headers=t.ext(tok)).status_code == 422


def test_rate_limit(t, monkeypatch):
    from app.shadow_ai import service
    monkeypatch.setattr(service, "EVENTS_PER_HOUR", 3)
    t.policy()
    tok, _ = t.token()
    for _ in range(3):
        assert t.event(tok).status_code == 200
    assert t.event(tok).status_code == 429


def test_audit_never_holds_keywords_or_tokens(t, Session):
    t.policy()
    tok, tid = t.token()
    t.client.delete(f"/security/shadow-ai/tokens/{tid}", headers=t.admin)
    with Session() as db:
        rows = db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == t.tid, m.AuditLog.event.like("shadow_ai.%"))).all()
        actions = {r.event for r in rows}
        assert {"shadow_ai.notice_confirmed", "shadow_ai.policy_changed", "shadow_ai.token_created", "shadow_ai.token_revoked"} <= actions
        assert not any("Falcon" in (r.detail or "") or tok in (r.detail or "") for r in rows)


def test_tenant_isolation(t, client, Session):
    other = T(client, Session, "B")
    t.policy()
    tok, tid = t.token()
    otok, otid = other.token()
    assert client.get("/security/shadow-ai/tokens", headers=other.admin).json()[0]["id"] == otid
    assert client.delete(f"/security/shadow-ai/tokens/{tid}", headers=other.admin).status_code == 404
    assert client.get("/security/shadow-ai/policy", headers=other.admin).json()["enabled"] is False
    assert client.get("/extension/policy", headers=other.ext(otok)).json()["enabled"] is False     # A's policy does not leak to B
    assert other.event(otok).status_code == 422
    t.event(tok)
    with Session() as db:
        assert {e.tenant_id for e in db.scalars(select(m.ShadowAiEvent)).all()} == {t.tid}
