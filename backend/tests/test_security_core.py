import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models as m
from app.security_core import findings as F
from app.security_core import scoring


@pytest.fixture()
def db(Session):
    with Session() as s:
        s.add_all([m.Tenant(name="A", api_key_hash="h1"), m.Tenant(name="B", api_key_hash="h2")])
        s.commit()
        yield s


def add(db, tenant=1, module="cloud", key="k1", severity="high", **kw):
    f, new = F.upsert_finding(db, tenant, module, key, severity, kw.pop("title", "Open SSH"), "why", "fix", **kw)
    db.commit()
    return f, new


def events(db):
    return [(a.event, a.detail) for a in db.scalars(select(m.AuditLog))]


# ---- dedupe and lifecycle
def test_a_new_issue_is_created_once_and_seen_again_only_updates_it(db):
    f, new = add(db)
    assert new and f.status == "open" and f.first_seen == f.last_seen
    later = f.first_seen + timedelta(days=1)
    f2, new2 = F.upsert_finding(db, 1, "cloud", "k1", "high", "Open SSH", "why", "fix", now=later)
    db.commit()
    assert not new2 and f2.id == f.id and f2.last_seen == later and f2.first_seen != later
    assert len(db.scalars(select(m.SecurityFinding)).all()) == 1
    assert [e for e, _ in events(db)].count("security.finding_created") == 1


def test_severity_and_text_refresh_on_every_sighting(db):
    f, _ = add(db, severity="low", title="old")
    add(db, severity="critical", title="new")
    db.refresh(f)
    assert (f.severity, f.title) == ("critical", "new")


def test_a_fixed_issue_that_comes_back_is_reopened_and_re_alertable(db):
    f, _ = add(db)
    f.alerted_at = m.now()
    assert F.mark_fixed(db, 1, "cloud", "k1")
    db.commit()
    assert f.status == "fixed"
    f2, new = add(db)
    assert new and f2.status == "open" and f2.alerted_at is None
    assert "security.finding_reopened" in [e for e, _ in events(db)]


@pytest.mark.parametrize("status", ["acknowledged", "ignored"])
def test_acknowledged_and_ignored_issues_stay_that_way_when_seen_again(db, status):
    f, _ = add(db)
    F.set_status(db, 1, f.id, status, "admin@a.com")
    db.commit()
    again, new = add(db)
    assert not new and again.status == status


def test_mark_fixed_only_touches_active_findings(db):
    f, _ = add(db)
    F.set_status(db, 1, f.id, "ignored", "admin@a.com")
    assert not F.mark_fixed(db, 1, "cloud", "k1") and f.status == "ignored"
    assert not F.mark_fixed(db, 1, "cloud", "never-seen")


def test_the_same_key_in_another_module_or_tenant_is_a_different_finding(db):
    a, _ = add(db, tenant=1)
    b, _ = add(db, tenant=2)
    c, _ = add(db, tenant=1, module="leaks")
    assert len({a.id, b.id, c.id}) == 3


@pytest.mark.parametrize("kw,kind", [({"severity": "urgent"}, "bad_severity"), ({"module": "magic"}, "bad_module")])
def test_bad_input_is_refused(db, kw, kind):
    with pytest.raises(F.FindingError) as e:
        add(db, **kw)
    assert e.value.kind == kind


def test_long_titles_and_keys_are_clipped_not_rejected(db):
    f, _ = add(db, key="k" * 500, title="t" * 500)
    assert len(f.dedupe_key) == 200 and len(f.title) == 200


# ---- status changes
def test_status_changes_are_audited_and_idempotent(db):
    f, _ = add(db)
    F.set_status(db, 1, f.id, "acknowledged", "admin@a.com")
    F.set_status(db, 1, f.id, "acknowledged", "admin@a.com")
    db.commit()
    rows = [(a.event, a.actor, a.detail) for a in db.scalars(select(m.AuditLog)) if a.event == "security.finding_status"]
    assert rows == [("security.finding_status", "admin@a.com", "cloud high: open->acknowledged")]


def test_unknown_status_and_other_tenants_findings_are_refused(db):
    f, _ = add(db, tenant=1)
    with pytest.raises(F.FindingError) as e:
        F.set_status(db, 1, f.id, "deleted", "x")
    assert e.value.kind == "bad_status"
    with pytest.raises(F.FindingError) as e:
        F.set_status(db, 2, f.id, "fixed", "x")                 # tenant 2 cannot touch tenant 1's finding
    assert e.value.kind == "not_found" and f.status == "open"


def test_audit_rows_never_contain_the_dedupe_key(db):
    add(db, key="jane.doe@acme.example.com:Adobe")
    assert not any("jane.doe" in d for _, d in events(db))


# ---- risk score
def seed(db, rows, tenant=1):
    for i, (module, severity, status) in enumerate(rows):
        f, _ = F.upsert_finding(db, tenant, module, f"k{i}", severity, "t")
        f.status = status
    db.commit()


def test_an_empty_tenant_scores_100(db):
    s = scoring.compute(db, 1)
    assert s.score == 100 and s.breakdown == {}


@pytest.mark.parametrize("rows,expected", [
    ([("cloud", "critical", "open")], 75), ([("cloud", "high", "open")], 88), ([("cloud", "medium", "open")], 96), ([("cloud", "low", "open")], 99),
    ([("cloud", "high", "acknowledged")], 88),                                     # acknowledged is still risk
    ([("cloud", "high", "fixed"), ("cloud", "critical", "ignored")], 100),         # fixed and accepted risk cost nothing
    ([("cloud", "critical", "open")] * 4, 60),                                     # 100 points of criticals, capped at 40 per module
    ([("cloud", "critical", "open")] * 2 + [("leaks", "high", "open")], 48),       # 40 (capped) + 12 = 52 points
])
def test_score_formula(db, rows, expected):
    seed(db, rows)
    assert scoring.compute(db, 1).score == expected


def test_the_score_never_goes_below_zero_and_one_module_cannot_hide_the_others(db):
    seed(db, [(mod, "critical", "open") for mod in ("cloud", "leaks", "keys") for _ in range(3)])
    s = scoring.compute(db, 1)
    assert s.score == 0 and all(v["points"] == 40 for v in s.breakdown.values())


def test_breakdown_is_per_module_with_counts_by_severity(db):
    seed(db, [("cloud", "high", "open"), ("cloud", "low", "open"), ("leaks", "medium", "open")])
    b = scoring.compute(db, 1).breakdown
    assert b["cloud"] == {"open": 2, "points": 13, "by_severity": {"low": 1, "medium": 0, "high": 1, "critical": 0}}
    assert b["leaks"]["points"] == 4


def test_scores_are_per_tenant(db):
    seed(db, [("cloud", "critical", "open")], tenant=1)
    assert scoring.compute(db, 2).score == 100 and scoring.compute(db, 1).score == 75


def test_history_is_kept(db):
    seed(db, [("cloud", "high", "open")])
    scoring.record(db, 1)
    f = db.scalars(select(m.SecurityFinding)).one()
    f.status = "fixed"
    scoring.record(db, 1)
    db.commit()
    rows = db.scalars(select(m.RiskScore).where(m.RiskScore.tenant_id == 1).order_by(m.RiskScore.id)).all()
    assert [r.score for r in rows] == [88, 100] and json.loads(rows[0].breakdown)["cloud"]["points"] == 12


def test_the_formula_is_documented_in_one_place():
    assert "critical 25" in scoring.FORMULA and "40 points per module" in scoring.FORMULA
