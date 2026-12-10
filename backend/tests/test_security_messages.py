import pathlib
import re

import pytest
from sqlalchemy import select

from app import models as m
from app.security_core import messages
from tests.fake_email import FakeEmailSender


@pytest.fixture()
def db(Session, monkeypatch):
    monkeypatch.setenv("PUBLIC_WEB_URL", "https://app.example.test")
    with Session() as s:
        a, b = m.Tenant(name="A", api_key_hash="h1", plan="pro"), m.Tenant(name="B", api_key_hash="h2", plan="pro")
        s.add_all([a, b])
        s.flush()
        s.add_all([m.User(tenant_id=a.id, email="boss@a.com", name="Boss", is_admin=True), m.User(tenant_id=a.id, email="emp@a.com", name="Emp"),
                   m.User(tenant_id=b.id, email="boss@b.com", name="Bea", is_admin=True)])
        s.commit()
        yield s


def action(db, summary="Disable key AKIA...1234 owned by Emp: approval requested", kind="disable_key"):
    a = m.ActionRequest(tenant_id=1, action_type=kind, summary=summary, target_user_id=2, requested_by_id=1, approver_id=1, status="pending", expires_at=m.now())
    db.add(a)
    db.flush()
    return a


def test_an_approval_email_names_what_is_asked_and_links_to_the_approvals_page(db):
    a = action(db)
    messages.queue(db, 1, 1, "approval_requested", "", a)
    db.commit()
    row = db.scalar(select(m.OutboundMessage))
    assert row.subject.startswith("[EsySecure Watch] Approval needed: Disable key") and "named as the approver" in row.body
    assert "https://app.example.test/approvals" in row.body and "not a guarantee" in row.body
    assert (row.tenant_id, row.user_id, row.action_id, row.status) == (1, 1, a.id, "queued")


def test_a_password_reset_email_carries_only_the_providers_own_link_and_never_a_password(db):
    a = action(db, "Password reset for Emp", "password_reset")
    messages.queue(db, 1, 2, "resolved", "https://sspr.example.test/reset", a)
    messages.queue(db, 1, 2, "resolved", "javascript:alert(1)", a)            # anything that is not an https link is shown as plain text, never as a reset link
    db.commit()
    first, second = db.scalars(select(m.OutboundMessage).order_by(m.OutboundMessage.id)).all()
    assert "https://sspr.example.test/reset" in first.body and "No password is ever sent by email" in first.body
    assert "Complete the password reset" not in second.body


@pytest.mark.parametrize("event,needle", [("escalated", "rejected, expired or could not be completed"), ("restore_result", "Test restore"), ("key_reminder", "needs attention"),
                                         ("exposure_alert_user", "No password is ever requested by email"), ("exposure_alert", "Leaked-password"), ("watchdog_alert", "Nothing was changed automatically"),
                                         ("security_alert", "high-severity"), ("something_else", "Notice")])
def test_each_event_has_wording_without_guarantees(db, event, needle):
    s, b = messages.compose(event, "Test restore worked.", None)
    assert needle in s + b and "guarantee" not in (s + b).lower().replace("not a guarantee", "")


def test_delivery_sends_marks_failures_and_keeps_everything_when_there_is_no_sender(db):
    for uid in (1, 2):
        messages.queue(db, 1, uid, "key_reminder", "Rotate it.")
    db.commit()
    assert messages.deliver(db, None) == {"sent": 0, "failed": 0, "waiting": 2}
    assert [r.status for r in db.scalars(select(m.OutboundMessage))] == ["queued", "queued"]
    ok = FakeEmailSender()
    assert messages.deliver(db, ok) == {"sent": 2, "failed": 0, "waiting": 0}
    assert sorted(t for t, _, _ in ok.sent) == ["boss@a.com", "emp@a.com"]
    messages.queue(db, 1, 1, "key_reminder", "Again.")
    db.commit()
    bad = FakeEmailSender()
    bad.fail = "smtp_down"
    assert messages.deliver(db, bad) == {"sent": 0, "failed": 1, "waiting": 0}
    last = db.scalars(select(m.OutboundMessage).order_by(m.OutboundMessage.id.desc())).first()
    assert (last.status, last.reason) == ("failed", "smtp_down")
    assert messages.deliver(db, ok) == {"sent": 0, "failed": 0, "waiting": 0}            # a failed one is not retried forever


def test_a_message_only_ever_goes_to_a_person_of_its_own_company(db):
    messages.queue(db, 1, 3, "key_reminder", "x")                                         # user 3 belongs to company B
    db.commit()
    s = FakeEmailSender()
    assert messages.deliver(db, s) == {"sent": 0, "failed": 1, "waiting": 0} and s.sent == []
    assert db.scalar(select(m.OutboundMessage)).reason == "no_recipient"


def test_the_alert_delivery_job_also_sends_these_emails(db):
    from app.security_core import notify
    messages.queue(db, 1, 2, "key_reminder", "Rotate it.")
    db.commit()
    s = FakeEmailSender()
    notify.deliver_queued(db, s)
    assert [t for t, _, _ in s.sent] == ["emp@a.com"]


# ---- EsySecure Watch must not depend on EsyIT Manage's tickets or chat bots
SECURE_WATCH = ["leaks.py", "exposures.py", "domains.py", "breach.py", "freescan.py", "watchdog", "cloud", "cloud_azure_api.py", "cloud_cost_api.py", "cloud_schedule_api.py",
                "compliance", "compliance_api.py", "shadow_ai", "keys", "backups", "agents", "security_core", "security_api.py", "alerts", "alerts_api.py", "watchdog_api.py"]


def _files():
    root = pathlib.Path(__file__).resolve().parent.parent / "app"
    for name in SECURE_WATCH:
        p = root / name
        yield from ([p] if p.is_file() else sorted(p.rglob("*.py")))


def test_no_secure_watch_module_creates_tickets_or_chat_notifications():
    bad = []
    for f in _files():
        text = f.read_text()
        if re.search(r"m\.Ticket\(|m\.Notification\(|\bnotify\(db|import .*\bnotify\b(?!ify)", text.replace("security_notify", "").replace("from app.security_core import notify", "")):
            bad.append(f.name)
    assert bad == [], f"EsySecure Watch modules must not use helpdesk tickets or chat notifications: {bad}"
