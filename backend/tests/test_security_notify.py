import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import jobs
from app import models as m
from app.emailer import EmailError
from app.security_core import daily, notify
from app.security_core import findings as F
from tests.fake_email import FakeEmailSender


@pytest.fixture()
def db(Session, monkeypatch):
    monkeypatch.setenv("PUBLIC_WEB_URL", "https://app.example.test")
    with Session() as s:
        a, b = m.Tenant(name="A", api_key_hash="h1", plan="pro"), m.Tenant(name="B", api_key_hash="h2", plan="pro")
        s.add_all([a, b])
        s.flush()
        s.add_all([m.User(tenant_id=a.id, email="admin@a.com", name="Ada", is_admin=True), m.User(tenant_id=a.id, email="emp@a.com", name="Emp"),
                   m.User(tenant_id=a.id, email="admin2@a.com", name="Bo", is_admin=True), m.User(tenant_id=b.id, email="admin@b.com", name="Bea", is_admin=True)])
        s.commit()
        yield s


def make(db, tenant=1, module="keys", severity="high", key="k", title="Key unused"):
    f, _ = F.upsert_finding(db, tenant, module, key, severity, title, "why", "fix")
    db.commit()
    return f


def alerts(db, **kw):
    q = select(m.SecurityAlert).order_by(m.SecurityAlert.id)
    for k, v in kw.items():
        q = q.where(getattr(m.SecurityAlert, k) == v)
    return db.scalars(q).all()


# ---- instant alerts
def test_high_and_critical_findings_queue_an_email_per_admin_and_a_chat_ticket_for_new_modules(db):
    f = make(db, severity="critical")
    assert notify.queue_instant(db, 1, [f]) == 1
    db.commit()
    emails = alerts(db, channel="email")
    assert sorted(a.mode for a in emails) == ["instant", "instant"] and all(a.status == "queued" for a in emails)
    assert {db.get(m.User, a.recipient_id).email for a in emails} == {"admin@a.com", "admin2@a.com"}      # admins only, not employees
    t = db.scalars(select(m.Ticket)).one()
    assert t.category == "security_alert" and t.status == "escalated" and "Key unused" in t.text
    assert sorted(n.event for n in db.scalars(select(m.Notification))) == ["security_alert", "security_alert"]
    assert f.alerted_at is not None


def test_modules_that_already_raise_their_own_chat_alert_only_get_the_email(db):
    for module in ("leaks", "cloud"):
        f = make(db, module=module, key=module)
        notify.queue_instant(db, 1, [f])
    db.commit()
    assert db.scalars(select(m.Ticket)).all() == [] and db.scalars(select(m.Notification)).all() == []
    assert len(alerts(db, channel="email")) == 4 and alerts(db, channel="chat") == []


@pytest.mark.parametrize("severity", ["medium", "low"])
def test_lower_severities_wait_for_the_digest(db, severity):
    f = make(db, severity=severity)
    assert notify.queue_instant(db, 1, [f]) == 0 and alerts(db) == [] and f.alerted_at is None


def test_nothing_is_queued_twice_or_for_a_disabled_module_or_without_admins(db):
    f = make(db)
    assert notify.queue_instant(db, 1, [f]) == 1 and notify.queue_instant(db, 1, [f]) == 0         # already alerted
    t = db.get(m.Tenant, 1)
    g = make(db, key="g")
    t.plan = "free"
    assert notify.queue_instant(db, 1, [g]) == 0                                                    # plan no longer includes the module
    db.query(m.User).filter_by(tenant_id=2).delete()
    h = make(db, tenant=2, key="h")
    assert notify.queue_instant(db, 2, [h]) == 0


def test_findings_of_another_tenant_are_ignored(db):
    other = make(db, tenant=2, key="x")
    assert notify.queue_instant(db, 1, [other]) == 0 and alerts(db) == []


# ---- digest
def test_digest_covers_unalerted_active_findings_once_and_not_fixed_or_ignored_ones(db):
    a = make(db, severity="medium", key="a", title="Medium one")
    b = make(db, severity="low", key="b", title="Low one")
    c = make(db, severity="low", key="c", title="Fixed one")
    d = make(db, severity="low", key="d", title="Ignored one")
    F.set_status(db, 1, c.id, "fixed", "x")
    F.set_status(db, 1, d.id, "ignored", "x")
    db.commit()
    assert notify.queue_digest(db, 1) == 2
    db.commit()
    digest = alerts(db, mode="digest")
    assert len(digest) == 2 and set(json.loads(digest[0].finding_ids)) == {a.id, b.id}
    assert a.alerted_at and b.alerted_at and not c.alerted_at
    assert notify.queue_digest(db, 1) == 0                                                          # nothing new, no empty digest


def test_digest_is_rate_limited_to_about_one_a_day(db):
    make(db, severity="low")
    notify.queue_digest(db, 1)
    db.commit()
    assert not notify.digest_age_ok(db, 1)
    for row in alerts(db, mode="digest"):                 # one row per admin
        row.created_at = row.created_at - timedelta(hours=21)
    db.commit()
    assert notify.digest_age_ok(db, 1)


# ---- delivery
def test_delivery_sends_a_clear_advisory_email_and_marks_it_sent(db):
    f = make(db, severity="critical", title="Backup vault is not locked")
    make(db, key="m", severity="medium", title="Medium thing")
    notify.queue_instant(db, 1, [f])
    db.commit()
    sender = FakeEmailSender()
    out = notify.deliver_queued(db, sender)
    assert out == {"sent": 2, "failed": 0, "waiting": 0}
    to, subject, body = sender.sent[0]
    assert to in ("admin@a.com", "admin2@a.com") and subject.startswith("[EsySecure Watch] Security alert: 1 new finding")
    assert "[CRITICAL] Backup vault is not locked" in body and "Medium thing" not in body                  # only what the alert covers
    assert "https://app.example.test/security" in body and "Advisory risk score:" in body and "not a guarantee" in body
    assert all(a.status == "sent" and a.sent_at for a in alerts(db, channel="email"))


def test_without_a_mail_server_alerts_wait_and_nothing_is_lost(db):
    f = make(db)
    notify.queue_instant(db, 1, [f])
    db.commit()
    assert notify.deliver_queued(db, None) == {"sent": 0, "failed": 0, "waiting": 2}
    assert all(a.status == "queued" for a in alerts(db, channel="email"))
    assert notify.deliver_queued(db, FakeEmailSender())["sent"] == 2                                       # sent as soon as a server exists


def test_a_failed_email_is_recorded_with_a_reason_code_and_the_finding_returns_to_the_digest(db):
    f = make(db)
    notify.queue_instant(db, 1, [f])
    db.commit()
    sender = FakeEmailSender()
    sender.fail = "unavailable"
    out = notify.deliver_queued(db, sender)
    assert out["failed"] == 2 and all(a.status == "failed" and a.reason == "unavailable" for a in alerts(db, channel="email"))
    db.refresh(f)
    assert f.alerted_at is None                                                                            # the next digest will carry it
    assert notify.queue_digest(db, 1) == 1


def test_long_lists_are_truncated_in_the_email(db):
    fs = [make(db, severity="medium", key=f"k{i}", title=f"Finding {i}") for i in range(25)]
    notify.queue_digest(db, 1)
    db.commit()
    sender = FakeEmailSender()
    notify.deliver_queued(db, sender)
    body = sender.sent[0][2]
    assert body.count("- [MEDIUM]") == 20 and "...and 5 more" in body and len(fs) == 25


def test_emails_never_contain_secret_looking_fields_or_other_tenants_findings(db):
    mine = make(db, tenant=1, severity="critical", title="Public bucket b1")
    theirs = make(db, tenant=2, severity="critical", title="TENANT-B-ONLY finding")
    notify.queue_instant(db, 1, [mine])
    notify.queue_instant(db, 2, [theirs])
    db.commit()
    sender = FakeEmailSender()
    notify.deliver_queued(db, sender)
    a_mail = [b for to, _, b in sender.sent if to.endswith("@a.com")]
    assert a_mail and all("TENANT-B-ONLY" not in b for b in a_mail)
    b_mail = [b for to, _, b in sender.sent if to.endswith("@b.com")]
    assert b_mail and all("Public bucket b1" not in b for b in b_mail)


# ---- the daily job
def test_daily_job_records_scores_queues_digests_and_delivers(db):
    make(db, severity="medium", title="Medium thing")
    sender = FakeEmailSender()
    out = daily.run_daily(db, sender)
    assert (out["tenants"], out["scored"], out["digests"], out["failed"]) == (2, 2, 1, 0)
    assert out["delivery"]["sent"] == 2
    scores = db.scalars(select(m.RiskScore).order_by(m.RiskScore.tenant_id)).all()
    assert [(s.tenant_id, s.score) for s in scores] == [(1, 96), (2, 100)]
    again = daily.run_daily(db, sender)                                                                    # idempotent per day: no second digest
    assert again["digests"] == 0 and again["delivery"]["sent"] == 0


def test_tenants_without_any_module_are_skipped_and_one_failure_does_not_stop_the_rest(db, monkeypatch):
    db.add(m.Tenant(name="Free", api_key_hash="h3", plan="free"))
    db.commit()
    make(db, severity="low")
    real = notify.queue_digest
    monkeypatch.setattr(notify, "queue_digest", lambda d, tid, now=None: (_ for _ in ()).throw(RuntimeError("boom")) if tid == 2 else real(d, tid, now))
    out = daily.run_daily(db, FakeEmailSender())
    assert out["tenants"] == 2 and out["failed"] == 1 and out["digests"] == 1


def test_security_daily_cli(Session, db, monkeypatch, capsys):
    make(db, severity="low")
    monkeypatch.setattr(jobs, "SessionLocal", Session)
    monkeypatch.setattr(jobs, "get_email_sender", lambda: FakeEmailSender())
    assert jobs.main(["security-daily"]) == 0
    assert "'digests': 1" in capsys.readouterr().out


def test_email_errors_expose_only_reason_codes(db):
    f = make(db)
    notify.queue_instant(db, 1, [f])
    db.commit()

    class Leaky:
        def send(self, to, subject, body):
            raise EmailError("auth")
    notify.deliver_queued(db, Leaky())
    assert {a.reason for a in alerts(db, channel="email")} == {"auth"}


def test_an_alert_that_somehow_references_another_tenants_finding_never_includes_it(db):
    mine = make(db, tenant=1, severity="critical", title="Mine")
    theirs = make(db, tenant=2, severity="critical", title="TENANT-B-SECRET-TITLE")
    notify.queue_instant(db, 1, [mine])
    db.commit()
    for a in alerts(db, channel="email"):
        a.finding_ids = json.dumps([mine.id, theirs.id])             # corrupted or forged id list
    db.commit()
    sender = FakeEmailSender()
    notify.deliver_queued(db, sender)
    assert sender.sent and all("TENANT-B-SECRET-TITLE" not in body for _, _, body in sender.sent)
    assert all("[CRITICAL] Mine" in body for _, _, body in sender.sent)
