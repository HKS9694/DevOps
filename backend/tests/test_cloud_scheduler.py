from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import crypto
from app import models as m
from app.cloud import schedule as sch
from app.cloud import scheduler
from app.cloud.provider import FakeProvider
from app.watchdog.scanner import RawFinding
from app.watchdog.service import run_scan

UTC = timezone.utc
GAP = timedelta(hours=6)
SG = "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"
EBS = "cost_unattached_ebs_volume"


def at(*a):
    return datetime(*a, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _no_jitter(monkeypatch):
    monkeypatch.setenv("WATCHDOG_SCHEDULE_JITTER_MINUTES", "0")


def make(Session, name="A", plan="pro", connect=True, tz="UTC"):
    with Session() as db:
        t = m.Tenant(name=name, api_key_hash=name, plan=plan, timezone=tz)
        db.add(t)
        db.flush()
        if connect:
            db.add(m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/ro",
                                   external_id_enc=crypto.encrypt("x"), status="connected"))
        db.commit()
        return t.id


def put(Session, tid, kind="security", freq="daily", times=("03:00",), now=None, **kw):
    spec = sch.parse(freq, list(times) if times else None, kw.get("weekdays"), kw.get("rule"), kw.get("hours"), GAP)
    with Session() as db:
        row = scheduler.set_schedule(db, tid, kind, spec, "admin@x.com")
        db.commit()
        return row.id


def force_due(Session, sid, when):
    with Session() as db:
        db.get(m.ScanSchedule, sid).next_run_at = when
        db.commit()


class Q:
    def __init__(self):
        self.jobs = []

    def __call__(self, tid, kinds, ids):
        self.jobs.append((tid, list(kinds), list(ids)))


def tick(Session, q, now):
    with Session() as db:
        return scheduler.tick(db, q, now=now)


def row(Session, sid):
    with Session() as db:
        return db.get(m.ScanSchedule, sid)


def audits(Session, event):
    with Session() as db:
        return db.scalars(select(m.AuditLog).where(m.AuditLog.event == event)).all()


def test_set_schedule_computes_next_run_in_the_company_zone_and_audits(Session):
    tid = make(Session, tz="Asia/Kolkata")
    sid = put(Session, tid, times=("03:00",))
    r = row(Session, sid)
    assert r.next_run_at.astimezone(UTC).minute == 30 and r.next_run_at.astimezone(UTC).hour == 21     # 03:00 IST
    assert [a.detail for a in audits(Session, "schedule.created")] == ["security: daily at 03:00"]
    put(Session, tid, times=("04:00",))
    assert len(audits(Session, "schedule.changed")) == 1


def test_changing_the_time_zone_moves_next_run_but_keeps_the_wall_clock_time(Session):
    tid = make(Session)
    sid = put(Session, tid, times=("03:00",))
    with Session() as db:
        scheduler.set_timezone(db, tid, "America/New_York", "admin@x.com")
        db.commit()
    nr = row(Session, sid).next_run_at.astimezone(sch.zone("America/New_York"))
    assert (nr.hour, nr.minute) == (3, 0)
    assert audits(Session, "tenant.timezone_changed")[0].detail == "America/New_York"
    with Session() as db, pytest.raises(sch.ScheduleError):
        scheduler.set_timezone(db, tid, "Not/AZone", "admin@x.com")


def test_tick_queues_one_scan_when_due_and_moves_to_the_next_slot(Session):
    tid = make(Session)
    sid = put(Session, tid, times=("03:00", "15:00"))
    q = Q()
    force_due(Session, sid, at(2026, 6, 1, 3, 0))
    out = tick(Session, q, at(2026, 6, 1, 3, 2))
    assert out["queued"] == 1 and q.jobs == [(tid, ["security"], [sid])]
    r = row(Session, sid)
    assert r.next_run_at.astimezone(UTC) == at(2026, 6, 1, 15, 0) and r.last_status == "queued"
    assert tick(Session, q, at(2026, 6, 1, 3, 7))["queued"] == 0              # not due again: no second job
    assert len(q.jobs) == 1 and len(audits(Session, "schedule.run_started")) == 1


def test_security_and_cost_due_together_become_one_combined_scan(Session):
    tid = make(Session)
    a, b = put(Session, tid, "security"), put(Session, tid, "cost")
    for s in (a, b):
        force_due(Session, s, at(2026, 6, 1, 3, 0))
    q = Q()
    tick(Session, q, at(2026, 6, 1, 3, 1))
    assert q.jobs == [(tid, ["cost", "security"], [a, b])]


def test_not_due_disabled_unconnected_and_module_off_are_left_alone(Session):
    now = at(2026, 6, 1, 3, 1)
    future = put(Session, make(Session, "F"))
    force_due(Session, future, at(2026, 6, 2, 3, 0))
    paused = put(Session, make(Session, "P"))
    with Session() as db:
        scheduler.set_enabled(db, db.get(m.ScanSchedule, paused), False, "a@x.com")
        db.commit()
    nocon = put(Session, make(Session, "N", connect=False))
    off = put(Session, make(Session, "O", plan="free"))
    for s in (nocon, off):
        force_due(Session, s, at(2026, 6, 1, 3, 0))
    q = Q()
    out = tick(Session, q, now)
    assert out["queued"] == 0 and q.jobs == [] and out["due"] == 0
    assert row(Session, paused).next_run_at is None


def test_missed_slots_give_one_catch_up_scan_not_a_burst(Session):
    tid = make(Session)
    sid = put(Session, tid, times=("03:00", "15:00"))
    force_due(Session, sid, at(2026, 6, 1, 3, 0))
    q = Q()
    tick(Session, q, at(2026, 6, 4, 9, 0))                                     # three days later
    assert len(q.jobs) == 1
    assert row(Session, sid).next_run_at.astimezone(UTC) == at(2026, 6, 4, 15, 0)
    assert tick(Session, q, at(2026, 6, 4, 9, 5))["queued"] == 0


def test_a_running_scan_is_retried_then_skipped_and_recorded(Session):
    tid = make(Session)
    sid = put(Session, tid)
    now = at(2026, 6, 1, 3, 10)
    with Session() as db:
        db.add(m.WatchdogScan(tenant_id=tid, status="running", started_at=now - timedelta(minutes=5)))
        db.commit()
    force_due(Session, sid, at(2026, 6, 1, 3, 0))
    q = Q()
    out = tick(Session, q, now)                                                # within the retry window: wait, no record
    assert out["retry"] == 1 and q.jobs == [] and row(Session, sid).next_run_at.astimezone(UTC) == at(2026, 6, 1, 3, 0)
    with Session() as db:
        assert db.scalars(select(m.ScanScheduleRun)).all() == []
    out = tick(Session, q, at(2026, 6, 1, 3, 31))                              # given up after 30 minutes
    assert out["skipped"] == 1 and q.jobs == []
    with Session() as db:
        runs = db.scalars(select(m.ScanScheduleRun)).all()
    assert [(r.status, r.reason) for r in runs] == [("skipped", "already_running")]
    assert row(Session, sid).next_run_at.astimezone(UTC) == at(2026, 6, 2, 3, 0)
    assert audits(Session, "schedule.run_skipped")


def test_a_scan_that_finished_recently_makes_the_same_kind_too_soon_but_not_the_other(Session):
    tid = make(Session)
    sec, cost = put(Session, tid, "security"), put(Session, tid, "cost")
    now = at(2026, 6, 1, 3, 10)
    with Session() as db:
        db.add(m.WatchdogScan(tenant_id=tid, status="done", kind="security", started_at=now - timedelta(hours=1),
                              finished_at=now - timedelta(minutes=50)))
        db.commit()
    for s in (sec, cost):
        force_due(Session, s, at(2026, 6, 1, 3, 0))
    q = Q()
    out = tick(Session, q, now)
    assert out["skipped"] == 1 and out["queued"] == 1
    assert q.jobs == [(tid, ["cost"], [cost])]
    assert row(Session, sec).last_status == "skipped:too_soon"


def test_the_backfill_row_without_next_run_is_initialised_not_run(Session):
    tid = make(Session)
    with Session() as db:
        db.add(m.ScanSchedule(tenant_id=tid, kind="security", frequency="daily", times="03:00"))
        db.commit()
    q = Q()
    out = tick(Session, q, at(2026, 6, 1, 10, 0))
    assert out["initialised"] == 1 and q.jobs == []
    with Session() as db:
        assert db.scalar(select(m.ScanSchedule.next_run_at)).astimezone(UTC) == at(2026, 6, 2, 3, 0)


def test_one_companys_failure_does_not_stop_the_others(Session, monkeypatch):
    a, b = make(Session, "A"), make(Session, "B")
    sa, sb = put(Session, a), put(Session, b)
    for s in (sa, sb):
        force_due(Session, s, at(2026, 6, 1, 3, 0))
    seen = []

    def enqueue(tid, kinds, ids):
        seen.append(tid)
        if tid == a:
            raise RuntimeError("queue down")

    with Session() as db:
        out = scheduler.tick(db, enqueue, now=at(2026, 6, 1, 3, 1))
    assert out["failed"] == 1 and out["queued"] == 1 and set(seen) == {a, b}


# ---- the job body, with a fake provider (no cloud)
def fake_scan(Session_, provider):
    return lambda db, tid, kinds: run_scan(db, tid, None, None, actor="schedule", kinds=kinds, provider=provider)[0]


def test_run_due_records_a_successful_run_and_findings(Session):
    tid = make(Session)
    sid = put(Session, tid)
    prov = FakeProvider(security=[RawFinding(SG, "sg-1", "us-east-1", "high", True)])
    with Session() as db:
        assert scheduler.run_due(db, tid, ["security"], [sid], fake_scan(Session, prov)) == "ran"
    assert prov.calls == ["verify", "security"]                                # no cost call for a security-only scan
    with Session() as db:
        assert [(r.kind, r.status) for r in db.scalars(select(m.ScanScheduleRun))] == [("security", "ran")]
        assert db.scalar(select(m.WatchdogScan)).kind == "security"
        assert db.scalar(select(m.WatchdogFinding)).check_id == SG
    assert audits(Session, "schedule.run_finished")


def test_a_cost_only_scan_does_not_resolve_security_findings_and_the_reverse(Session):
    tid = make(Session)
    sec, cost = put(Session, tid, "security"), put(Session, tid, "cost")
    with Session() as db:
        for check, cat in ((SG, "security"), (EBS, "cost")):
            db.add(m.WatchdogFinding(tenant_id=tid, category=cat, check_id=check, resource="r", region="us-east-1", severity="low",
                                     provider="fake", account_ref="fake-1"))
        db.commit()
    nothing_found = FakeProvider(security=[], cost=[], cost_ran={EBS})
    with Session() as db:
        scheduler.run_due(db, tid, ["cost"], [cost], fake_scan(Session, nothing_found))
    with Session() as db:
        st = {f.check_id: f.status for f in db.scalars(select(m.WatchdogFinding))}
    assert st == {SG: "new", EBS: "resolved"}                                  # only the cost check ran
    nothing_found = FakeProvider(security=[RawFinding("iam_root_mfa_enabled", "x", "us-east-1", "high", False)])
    with Session() as db:
        db.scalar(select(m.WatchdogFinding).where(m.WatchdogFinding.check_id == EBS)).status = "new"
        db.commit()
        scheduler.run_due(db, tid, ["security"], [sec], fake_scan(Session, nothing_found))
    with Session() as db:
        st = {f.check_id: f.status for f in db.scalars(select(m.WatchdogFinding))}
    assert st[EBS] == "new"                                                    # a security scan never touches cost findings


def test_provider_failure_is_a_failed_run_with_a_reason_code_only(Session):
    tid = make(Session)
    sid = put(Session, tid)
    prov = FakeProvider(fail={"security": "timeout"})
    with Session() as db:
        assert scheduler.run_due(db, tid, ["security"], [sid], fake_scan(Session, prov)) == "failed"
    with Session() as db:
        r = db.scalar(select(m.ScanScheduleRun))
        assert (r.status, r.reason) == ("failed", "security:timeout")
        assert db.scalar(select(m.WatchdogScan)).status == "failed"
    assert row(Session, sid).last_status == "failed:security:timeout"


def test_a_rejected_role_is_a_skipped_run(Session):
    tid = make(Session)
    sid = put(Session, tid)
    with Session() as db:
        assert scheduler.run_due(db, tid, ["security"], [sid], fake_scan(Session, FakeProvider(ok=False))) == "skipped"
    assert row(Session, sid).last_status == "skipped:role_not_ok"


def test_unexpected_error_in_the_job_is_a_failed_run_not_a_crash(Session):
    tid = make(Session)
    sid = put(Session, tid)

    def boom(db, t, k):
        raise RuntimeError("secret-looking text must not be stored")

    with Session() as db:
        assert scheduler.run_due(db, tid, ["security"], [sid], boom) == "failed"
    with Session() as db:
        r = db.scalar(select(m.ScanScheduleRun))
        assert (r.status, r.reason) == ("failed", "error")


def test_run_due_only_records_for_the_given_tenants_schedules(Session):
    a, b = make(Session, "A"), make(Session, "B")
    sa, sb = put(Session, a), put(Session, b)
    with Session() as db:
        scheduler.run_due(db, a, ["security"], [sa, sb], fake_scan(Session, FakeProvider()))      # a foreign id is ignored
    with Session() as db:
        assert {r.tenant_id for r in db.scalars(select(m.ScanScheduleRun))} == {a}


def test_purge_deletes_only_old_run_records(Session):
    tid = make(Session)
    sid = put(Session, tid)
    with Session() as db:
        db.add_all([m.ScanScheduleRun(tenant_id=tid, schedule_id=sid, kind="security", status="ran", at=at(2026, 1, 1)),
                    m.ScanScheduleRun(tenant_id=tid, schedule_id=sid, kind="security", status="ran", at=at(2026, 6, 1))])
        db.commit()
        assert scheduler.purge(db, now=at(2026, 6, 10)) == 1
        assert len(db.scalars(select(m.ScanScheduleRun)).all()) == 1


def test_existing_run_scan_default_still_runs_both_kinds_and_is_unchanged_for_callers(Session):
    tid = make(Session)
    prov = FakeProvider(security=[RawFinding(SG, "sg", "us-east-1", "high", True)], cost=[], cost_ran={EBS})
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, provider=prov)
    assert prov.calls == ["verify", "security", "cost"] and scan.kind == "all" and len(new) == 1
