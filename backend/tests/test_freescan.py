from datetime import timedelta

import pytest
from sqlalchemy import select

from app import deps, freescan, jobs, main
from app import models as m
from app.breach import Breach
from app.emailer import EmailError, SmtpSender
from tests.fake_breach import FakeBreachSource
from tests.fake_email import FakeEmailSender

ADOBE = Breach("Adobe", "2013-10-04", ("Email addresses", "Passwords"))
SPAM = Breach("SpamList", "2021-01-01", ("Email addresses",))
EMAIL = "jane@acme.example.com"


@pytest.fixture()
def fs(client, Session, monkeypatch):
    monkeypatch.setenv("FREE_SCAN_PEPPER", "p" * 32)
    monkeypatch.setenv("PUBLIC_WEB_URL", "https://app.example.test")
    mail, src = FakeEmailSender(), FakeBreachSource()
    main.app.dependency_overrides[deps.get_email_sender] = lambda: mail
    main.app.dependency_overrides[deps.get_breach_source] = lambda: src

    class F:
        pass
    f = F()
    f.client, f.Session, f.mail, f.src = client, Session, mail, src
    f.start = lambda email=EMAIL, consent=True, **kw: client.post(
        "/public/free-scan", json={"email": email, "consent": consent}, **kw)
    f.token = lambda: mail.sent[-1][2].split("#")[1].split()[0]
    f.verify = lambda tok=None: client.post("/public/free-scan/verify", json={"token": tok or f.token()})
    f.rows = lambda model: Session().scalars(select(model)).all()
    return f


def test_happy_path_sends_a_link_and_the_link_returns_count_and_band_only(fs):
    fs.src.by_email[EMAIL] = [ADOBE, SPAM]
    r = fs.start()
    assert r.status_code == 202 and r.json() == {"status": "check_your_email"}
    to, subject, body = fs.mail.sent[0]
    assert to == EMAIL and "https://app.example.test/free-scan/verify#" in body
    out = fs.verify().json()
    assert out["breach_count"] == 2 and out["severity"] == "high"
    assert set(out) == {"breach_count", "severity", "guidance"}
    assert "Adobe" not in str(out)
    row = fs.rows(m.FreeScan)[0]
    assert (row.breach_count, row.severity, row.email_enc) == (2, "high", None)   # address gone after use
    assert row.consent_version == freescan.CONSENT_VERSION


def test_clean_address_gets_none_band(fs):
    fs.start()
    assert fs.verify().json()["severity"] == "none"


def test_response_does_not_reveal_whether_the_address_is_breached_or_deliverable(fs):
    fs.src.by_email[EMAIL] = [ADOBE]
    a = fs.start(EMAIL)
    fs.mail.fail = "invalid_address"
    b = fs.start("nobody@acme.example.com")
    assert (a.status_code, a.json()) == (b.status_code, b.json())
    assert fs.src.email_calls == []                 # nothing is looked up before the link is used


def test_token_is_single_use_and_expires(fs):
    fs.start()
    tok = fs.token()
    assert fs.verify(tok).status_code == 200
    assert fs.verify(tok).status_code == 404
    fs.mail.sent.clear()
    fs.start("other@acme.example.com")
    tok2 = fs.token()
    with fs.Session() as db:
        row = db.scalars(select(m.FreeScan).order_by(m.FreeScan.id.desc())).first()
        row.expires_at = row.expires_at - timedelta(hours=1)
        db.commit()
    assert fs.verify(tok2).status_code == 404
    assert fs.verify("x" * 30).status_code == 404


def test_token_and_address_are_not_stored_in_the_clear(fs):
    fs.start()
    tok = fs.token()
    row = fs.rows(m.FreeScan)[0]
    dump = " ".join(str(v) for v in (row.token_hash, row.email_hash, row.email_enc))
    assert tok not in dump and EMAIL not in dump and "acme" not in dump
    events = " ".join(e.key for e in fs.rows(m.RateLimitEvent))
    assert EMAIL not in events and "testclient" not in events and "acme" not in events


def test_consent_and_input_validation(fs):
    assert fs.start(consent=False).status_code == 422
    for bad in ("", "no-at-sign", "a@b", "x@y.com\r\nBcc: evil@x.com", "a b@c.com", "a" * 300 + "@x.com"):
        assert fs.start(bad).status_code == 422, bad
    assert fs.client.post("/public/free-scan", json={"email": EMAIL, "consent": True, "x": 1}).status_code == 422
    assert fs.mail.sent == [] and fs.rows(m.FreeScan) == []
    c = fs.client.get("/public/free-scan/consent").json()
    assert c["version"] == freescan.CONSENT_VERSION and "legal advice" in c["text"]


def test_per_address_limit_sends_nothing_but_looks_exactly_like_success(fs):
    answers = [fs.start() for _ in range(5)]
    assert [(r.status_code, r.json()) for r in answers] == [(202, {"status": "check_your_email"})] * 5    # no 429 to learn from
    assert len(fs.mail.sent) == 3 and len(fs.rows(m.FreeScan)) == 3


def test_rate_limit_per_ip_and_trust_of_forwarded_header(fs, monkeypatch):
    codes = [fs.start(f"u{i}@d{i}.example.com").status_code for i in range(6)]
    assert codes == [202] * 5 + [429]
    # a spoofed left-most X-Forwarded-For does nothing unless we trust our proxy, and then only the last hop
    assert fs.start("z@z.example.com", headers={"X-Forwarded-For": "9.9.9.9"}).status_code == 429
    monkeypatch.setenv("FREE_SCAN_TRUST_XFF", "1")
    assert fs.start("z@z.example.com", headers={"X-Forwarded-For": "1.1.1.1, 9.9.9.9"}).status_code == 202
    # changing the left-most (client-controlled) entry does not give a fresh allowance
    codes = [fs.start(f"v{i}@v{i}.example.com", headers={"X-Forwarded-For": f"6.6.6.{i}, 9.9.9.9"}).status_code
             for i in range(5)]
    assert codes == [202, 202, 202, 202, 429]


def test_rate_limit_per_domain(fs, monkeypatch):
    monkeypatch.setenv("FREE_SCAN_PER_IP_HOUR", "1000")
    monkeypatch.setenv("FREE_SCAN_PER_DOMAIN_DAY", "3")
    codes = [fs.start(f"u{i}@big.example.com").status_code for i in range(5)]
    assert codes == [202] * 5 and len(fs.mail.sent) == 3                             # same answer, nothing sent after the limit
    assert fs.start("u@small.example.com").status_code == 202 and len(fs.mail.sent) == 4


def test_global_daily_lookup_budget(fs, monkeypatch):
    monkeypatch.setenv("FREE_SCAN_DAILY_BUDGET", "1")
    monkeypatch.setenv("FREE_SCAN_PER_IP_HOUR", "1000")
    fs.start("a@a.example.com")
    t1 = fs.token()
    fs.start("b@b.example.com")
    t2 = fs.token()
    assert fs.verify(t1).status_code == 200
    assert fs.verify(t2).status_code == 503
    assert len(fs.src.email_calls) == 1


def test_source_failure_is_generic_and_the_link_can_be_retried(fs):
    fs.start()
    tok = fs.token()
    fs.src.fail = "auth"
    r = fs.verify(tok)
    assert r.status_code == 503 and "auth" not in r.text and "key" not in r.text.lower()
    fs.src.fail = None
    assert fs.verify(tok).status_code == 200


def test_email_failure_still_returns_the_same_answer_and_leaks_nothing(fs):
    fs.mail.fail = "unavailable"
    r = fs.start()
    assert r.status_code == 202 and r.json() == {"status": "check_your_email"}


def test_inert_without_configuration(client, monkeypatch):
    monkeypatch.delenv("FREE_SCAN_PEPPER", raising=False)
    monkeypatch.delenv("SMTP_HOST", raising=False)
    main.app.dependency_overrides[deps.get_email_sender] = lambda: None
    main.app.dependency_overrides[deps.get_breach_source] = lambda: None
    assert client.post("/public/free-scan", json={"email": EMAIL, "consent": True}).status_code == 503
    assert client.post("/public/free-scan/verify", json={"token": "x" * 30}).status_code == 503
    monkeypatch.setenv("FREE_SCAN_PEPPER", "short")
    main.app.dependency_overrides[deps.get_email_sender] = lambda: FakeEmailSender()
    assert client.post("/public/free-scan", json={"email": EMAIL, "consent": True}).status_code == 503


def test_no_tenant_data_is_touched_or_exposed(fs, client):
    from tests.conftest import make_tenant
    make_tenant(client, "A")
    fs.src.by_email["admin@a.com"] = [ADOBE]
    fs.start("admin@A.com")
    assert fs.verify().json()["breach_count"] == 1
    assert fs.rows(m.Exposure) == [] and fs.rows(m.Ticket) == [] and fs.rows(m.Notification) == []
    assert client.get("/actions/pending", headers={"X-API-Key": "nope"}).status_code in (401, 403, 422)


def test_purge_clears_old_data(fs):
    fs.start()
    now = freescan._now()
    with fs.Session() as db:
        db.add(m.RateLimitEvent(key="old", created_at=now - timedelta(days=3)))
        db.commit()
        r = freescan.purge(db, now + timedelta(hours=1))
        assert r["emails_cleared"] == 1 and r["rate_events_deleted"] == 1 and r["scans_deleted"] == 0
        assert db.scalars(select(m.FreeScan)).first().email_enc is None
        r = freescan.purge(db, now + timedelta(days=31))
        assert r["scans_deleted"] == 1 and db.scalars(select(m.FreeScan)).first() is None


def test_purge_cli(fs, monkeypatch, capsys):
    monkeypatch.setattr(jobs, "SessionLocal", fs.Session)
    assert jobs.main(["purge"]) == 0 and "scans_deleted" in capsys.readouterr().out


def test_smtp_sender_never_shows_credentials_and_rejects_header_injection(monkeypatch):
    s = SmtpSender("smtp.invalid", 587, "user", "hunter2-secret", "no-reply@example.test")
    assert "hunter2" not in repr(s) and "user" not in repr(s)
    with pytest.raises(EmailError) as e:
        s.send("a@b.com\r\nBcc: x@y.com", "hi", "body")
    assert e.value.reason == "invalid_address"
    with pytest.raises(EmailError) as e:
        s.send("a@b.com", "hi", "body")          # host does not resolve: generic reason, no details
    assert e.value.reason == "unavailable" and "smtp.invalid" not in str(e.value)
    with pytest.raises(EmailError):
        SmtpSender("", 587, "", "", "")


def test_silent_limits_still_count_against_the_ip_so_they_cannot_be_used_to_probe(fs):
    codes = [fs.start().status_code for _ in range(7)]      # 3 sent, then silent drops, then the per-IP 429 (limit 5/hour)
    assert codes == [202, 202, 202, 202, 202, 429, 429]
