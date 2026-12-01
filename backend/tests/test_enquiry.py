from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app import deps
from app import enquiry as E
from app import models as m
from tests.conftest import ADMIN
from tests.fake_email import FakeEmailSender

GOOD = {"kind": "demo", "product": "esyit_manage", "name": "Asha Rao", "email": "Asha@Example.com", "company": "Rao Traders",
        "message": "We have 40 staff and would like a demo of the IT helpdesk please.", "consent": True}


@pytest.fixture()
def env(client, monkeypatch):
    mail = FakeEmailSender()
    from app import main
    main.app.dependency_overrides[deps.get_email_sender] = lambda: mail
    monkeypatch.setenv("FREE_SCAN_PEPPER", "p" * 32)
    monkeypatch.setenv("ENQUIRY_NOTIFY_EMAIL", "team@esyshapes.test")
    client.mail = mail
    return client


def post(c, **over):
    return c.post("/public/enquiry", json={**GOOD, **over})


def rows(Session):
    with Session() as db:
        return db.scalars(select(m.Enquiry).order_by(m.Enquiry.id)).all()


def test_consent_text_is_public_and_marked_placeholder(env):
    r = env.get("/public/enquiry/consent")
    assert r.status_code == 200 and r.json()["version"] == E.CONSENT_VERSION and "PLACEHOLDER" in r.json()["text"]


def test_a_valid_enquiry_is_stored_emailed_and_nothing_is_echoed(env, Session):
    r = post(env)
    assert r.status_code == 202 and r.json() == {"status": "received"}
    [e] = rows(Session)
    assert (e.kind, e.product, e.email, e.company, e.status, e.notified) == ("demo", "esyit_manage", "asha@example.com", "Rao Traders", "new", True)
    assert e.ip_hash and "testclient" not in e.ip_hash and len(e.ip_hash) == 64
    (to, subject, body), = env.mail.sent
    assert to == "team@esyshapes.test" and subject == "[Esy Shapes] New demo enquiry (EsyIT Manage)" and "Asha Rao" in body and "40 staff" in body


def test_an_email_outage_or_no_email_setup_never_loses_the_enquiry(env, Session, monkeypatch):
    env.mail.fail = "smtp_down"
    assert post(env).status_code == 202
    monkeypatch.delenv("ENQUIRY_NOTIFY_EMAIL")
    assert post(env, email="b@example.com").status_code == 202
    from app import main
    main.app.dependency_overrides[deps.get_email_sender] = lambda: None
    assert post(env, email="c@example.com").status_code == 202
    assert [e.notified for e in rows(Session)] == [False, False, False]


@pytest.mark.parametrize("bad", [{"kind": "spam"}, {"product": "other"}, {"name": "  "}, {"email": "not-an-email"}, {"email": "a@b"}, {"message": "too short"},
                                 {"message": "x" * 2001}, {"email": "a@example.com\r\nBcc: x@evil.com"}])
def test_invalid_fields_are_refused_and_nothing_is_stored(env, Session, bad):
    assert post(env, **bad).status_code == 422 and rows(Session) == []


def test_consent_is_required(env, Session):
    assert post(env, consent=False).status_code == 422 and rows(Session) == []


def test_unknown_fields_are_refused(env):
    r = env.post("/public/enquiry", json={**GOOD, "is_admin": True})
    assert r.status_code == 422


def test_a_filled_honeypot_looks_like_success_but_stores_and_sends_nothing(env, Session):
    r = post(env, website="http://spam.example")
    assert r.status_code == 202 and r.json() == {"status": "received"} and rows(Session) == [] and env.mail.sent == []


def test_secrets_and_control_characters_are_cleaned(env, Session):
    post(env, name="Asha\r\nRao‮", company="Rao\x00 Traders", message="Please call me. My password is Hunter2Hunter2 and the card is 4111 1111 1111 1111.\x07")
    [e] = rows(Session)
    assert "\n" not in e.name and "‮" not in e.name and "\x00" not in e.company
    assert "Hunter2" not in e.message and "4111 1111" not in e.message and "\x07" not in e.message


def test_the_notification_subject_cannot_be_injected(env):
    post(env, kind="demo", name="Asha\r\nBcc: x@evil.com")
    subject = env.mail.sent[0][1]
    assert "\n" not in subject and "\r" not in subject and "Bcc" not in subject


def test_rate_limits_per_visitor_address_and_day(env, monkeypatch):
    monkeypatch.setenv("ENQUIRY_PER_IP_HOUR", "2")
    assert post(env, email="a@example.com").status_code == 202 and post(env, email="b@example.com").status_code == 202
    assert post(env, email="c@example.com").status_code == 429
    monkeypatch.setenv("ENQUIRY_PER_IP_HOUR", "100")
    monkeypatch.setenv("ENQUIRY_PER_EMAIL_DAY", "2")
    assert post(env, email="d@example.com").status_code == 202 and post(env, email="d@example.com").status_code == 202
    assert post(env, email="d@example.com").status_code == 429 and post(env, email="D@Example.com").status_code == 429       # case does not dodge it
    monkeypatch.setenv("ENQUIRY_PER_EMAIL_DAY", "100")
    monkeypatch.setenv("ENQUIRY_DAILY_BUDGET", "5")
    assert post(env, email="e@example.com").status_code == 202 and post(env, email="f@example.com").status_code == 429


def test_not_configured_fails_closed(env, monkeypatch):
    monkeypatch.delenv("FREE_SCAN_PEPPER")
    assert post(env).status_code == 503


def test_the_rate_limit_keys_hold_no_raw_address_or_ip(env, Session):
    post(env)
    with Session() as db:
        keys = [k.key for k in db.scalars(select(m.RateLimitEvent))]
    assert keys and not any("example.com" in k or "testclient" in k or "127.0" in k for k in keys)


# ---- our team's list (admin token)
def test_the_list_needs_the_admin_token_and_can_mark_handled(env, Session):
    post(env)
    assert env.get("/admin/enquiries").status_code in (401, 403) and env.get("/admin/enquiries", headers={"X-Admin-Token": "nope"}).status_code in (401, 403)
    r = env.get("/admin/enquiries", headers=ADMIN).json()
    assert r["total"] == 1 and r["items"][0]["email"] == "asha@example.com"
    eid = r["items"][0]["id"]
    assert env.post(f"/admin/enquiries/{eid}/handled").status_code in (401, 403)
    assert env.post(f"/admin/enquiries/{eid}/handled", headers=ADMIN).json()["status"] == "handled"
    assert env.get("/admin/enquiries", params={"status": "new"}, headers=ADMIN).json()["total"] == 0
    assert env.post("/admin/enquiries/9999/handled", headers=ADMIN).status_code == 404
    for p in ({"status": "x"}, {"limit": 0}, {"offset": -1}):
        assert env.get("/admin/enquiries", params=p, headers=ADMIN).status_code == 422


def test_a_tenant_admin_or_employee_login_cannot_read_enquiries(env):
    from tests.conftest import hdr, make_tenant
    post(env)
    key = make_tenant(env, "A")
    for h in (hdr(key, "admin@A.com"), {"X-API-Key": key}):
        assert env.get("/admin/enquiries", headers=h).status_code in (401, 403)


def test_old_enquiries_are_purged_after_a_year(env, Session):
    post(env, email="old@example.com")
    post(env, email="new@example.com")
    with Session() as db:
        db.execute(update(m.Enquiry).where(m.Enquiry.email == "old@example.com").values(created_at=m.now() - timedelta(days=366)))
        db.commit()
        assert E.purge(db) == 1
        assert [e.email for e in db.scalars(select(m.Enquiry))] == ["new@example.com"]
