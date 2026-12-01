from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models as m
from app.security_core.daily import run_daily
from app.shadow_ai import findings as SF
from tests.test_shadow_ai_api import T


@pytest.fixture()
def t(client, Session):
    return T(client, Session)


def add(Session, t, site="chatgpt", rule="pan", action="blocked", count=1, user=True, age=timedelta(0)):
    with Session() as db:
        uid = db.scalar(select(m.User.id).where(m.User.tenant_id == t.tid, m.User.email == "emp@x.com")) if user else None
        tok = db.scalar(select(m.ExtensionToken.id).where(m.ExtensionToken.tenant_id == t.tid))
        if tok is None:                                                       # a real token row: PostgreSQL enforces the foreign key
            row = m.ExtensionToken(tenant_id=t.tid, token_hash=f"test-{t.tid}", label="t", created_by="x")
            db.add(row)
            db.flush()
            tok = row.id
        db.add(m.ShadowAiEvent(tenant_id=t.tid, token_id=tok, user_id=uid, site=site, rule=rule, action=action, count=count,
                               created_at=m.now() - age))
        db.commit()


def shadow(Session, t):
    with Session() as db:
        return db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == t.tid, m.SecurityFinding.module == "shadow_ai")).all()


def test_hits_become_one_finding_per_site_and_rule_without_names(t, Session):
    t.policy()
    t.token()
    add(Session, t, count=2)
    add(Session, t, count=3, action="warned")
    add(Session, t, rule="keyword")
    add(Session, t, site="claude")
    add(Session, t, rule="site_use", action="seen")           # usage is not a finding
    with Session() as db:
        new = SF.sync(db, t.tid)
        db.commit()
    assert len(new) == 3
    rows = shadow(Session, t)
    assert {f.dedupe_key for f in rows} == {"shadow:chatgpt:pan", "shadow:chatgpt:keyword", "shadow:claude:pan"}
    pan = next(f for f in rows if f.dedupe_key == "shadow:chatgpt:pan")
    assert pan.severity == "high" and "5 times" in pan.title
    assert not any("emp@x.com" in (f.title + f.why + f.fix) for f in rows)
    with Session() as db:
        assert SF.sync(db, t.tid) == []                         # a second run adds nothing
        db.commit()
    assert len(shadow(Session, t)) == 3


def test_a_quiet_fortnight_marks_the_finding_fixed(t, Session):
    t.policy()
    t.token()
    add(Session, t)
    with Session() as db:
        SF.sync(db, t.tid)
        db.commit()
        SF.sync(db, t.tid, now=m.now() + timedelta(days=15))
        db.commit()
    assert [f.status for f in shadow(Session, t)] == ["fixed"]


def test_old_hits_do_not_count(t, Session):
    add(Session, t, age=timedelta(days=20))
    with Session() as db:
        assert SF.sync(db, t.tid) == []


def test_usage_is_aggregate_only(t, Session):
    add(Session, t, rule="site_use", action="seen")
    add(Session, t, count=2, action="blocked")
    add(Session, t, count=1, action="warned")
    add(Session, t, site="claude", rule="keyword", action="proceeded")
    r = t.client.get("/security/shadow-ai/usage", headers=t.admin).json()
    chat = next(s for s in r["sites"] if s["site"] == "chatgpt")
    assert chat == {"site": "chatgpt", "name": "ChatGPT", "people": 1, "visits": 1, "rule_hits": 3}
    pan = next(x for x in r["rules"] if x["rule"] == "pan")
    assert pan["count"] == 3 and pan["blocked"] == 2
    assert "emp@x.com" not in str(r)
    assert t.client.get("/security/shadow-ai/usage?days=0", headers=t.admin).status_code == 422
    assert t.client.get("/security/shadow-ai/usage", headers=t.emp).status_code == 403


def test_usage_and_findings_are_tenant_isolated(t, client, Session):
    other = T(client, Session, "B")
    add(Session, t)
    assert other.client.get("/security/shadow-ai/usage", headers=other.admin).json() == {"days": 30, "sites": [], "rules": []}
    with Session() as db:
        assert SF.sync(db, other.tid) == []
        db.commit()
    assert shadow(Session, other) == []


def test_the_daily_job_syncs_for_plans_with_the_module_only(t, client, Session):
    free = T(client, Session, "Free", plan="free")
    add(Session, t)
    add(Session, free)
    with Session() as db:
        run_daily(db, None)
    assert len(shadow(Session, t)) == 1 and shadow(Session, free) == []


def test_events_are_purged_after_90_days(t, Session):
    add(Session, t, age=timedelta(days=91))
    add(Session, t)
    with Session() as db:
        assert SF.purge(db) == 1
        assert len(db.scalars(select(m.ShadowAiEvent)).all()) == 1
