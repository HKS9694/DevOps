import json

import pytest
from sqlalchemy import select

from app import deps
from app import models as m
from app.breach import Breach
from app.exposures import record_exposures, severity_for
from tests.conftest import make_tenant, tenant_id_of

VERIFIED = {"acme.example.com"}
ADOBE = Breach("Adobe", "2013-10-04", ("Email addresses", "Passwords", "Password hints"))


@pytest.mark.parametrize("classes,expected", [
    (("Email addresses", "Passwords"), "high"), (("passwords",), "high"), (("Auth tokens",), "high"),
    (("API keys",), "high"), (("Password hints",), "medium"), (("Security questions and answers",), "medium"),
    (("Credit cards",), "medium"), (("Usernames", "Email addresses"), "medium"),
    (("Email addresses",), "low"), (("Phone numbers", "IP addresses"), "low"), ((), "low"),
])
def test_severity_rules(classes, expected):
    assert severity_for(classes) == expected


def test_new_exposures_are_stored_once_with_only_facts(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    with Session() as db:
        new = record_exposures(db, tid, "Jane@Acme.Example.com", [ADOBE, Breach("Gawker", "2010-12-11", ("Passwords",))], VERIFIED)
        db.commit()
        assert [e.breach_name for e in new] == ["Adobe", "Gawker"]
        again = record_exposures(db, tid, "jane@acme.example.com", [ADOBE, Breach("LinkedIn", None, ("Passwords",))], VERIFIED)
        db.commit()
        assert [e.breach_name for e in again] == ["LinkedIn"]            # only what is new
        rows = db.scalars(select(m.Exposure).order_by(m.Exposure.id)).all()
        assert [r.email for r in rows] == ["jane@acme.example.com"] * 3   # normalised to lowercase
        assert rows[0].severity == "high" and rows[0].status == "new" and rows[0].alerted_at is None
        assert json.loads(rows[0].data_classes) == ["Email addresses", "Passwords", "Password hints"]
        assert rows[2].breach_date is None
        events = [a.event for a in db.scalars(select(m.AuditLog))]
        assert events.count("exposure.recorded") == 3


def test_there_is_no_column_that_could_hold_a_secret():
    cols = {c.name for c in m.Exposure.__table__.columns}
    assert cols == {"id", "tenant_id", "email", "user_id", "breach_name", "breach_date",
                    "data_classes", "severity", "status", "first_seen_at", "alerted_at"}


def test_nothing_secret_reaches_the_database_even_if_a_provider_sends_it(client, Session):
    from app.breach import clean_breach
    raw = {"Name": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Passwords"], "Password": "hunter2",
           "PasswordHash": "5f4dcc3b5aa765d61d8327deb882cf99", "Hint": "my dog", "Token": "tok-123"}
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    with Session() as db:
        record_exposures(db, tid, "jane@acme.example.com", [clean_breach(raw)], VERIFIED)
        db.commit()
        dump = json.dumps([[str(getattr(r, c.name)) for c in r.__table__.columns]
                           for r in db.scalars(select(m.Exposure))]
                          + [[a.detail, a.actor, a.event] for a in db.scalars(select(m.AuditLog))])
    for secret in ("hunter2", "5f4dcc3b", "my dog", "tok-123"):
        assert secret not in dump


@pytest.mark.parametrize("email", ["jane@other.example.com", "jane@sub.acme.example.com", "jane@gmail.com",
                                   "jane@", "not-an-email", "jane@acme.example.com.evil.io"])
def test_addresses_outside_the_verified_domains_are_never_stored(client, Session, email):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    with Session() as db:
        assert record_exposures(db, tid, email, [ADOBE], VERIFIED) == []
        db.commit()
        assert db.scalars(select(m.Exposure)).all() == []


def test_exposures_link_to_the_users_of_that_tenant_only(client, Session):
    ka = make_tenant(client, "A")
    make_tenant(client, "B")
    client.post("/users", json={"email": "jane@acme.example.com", "name": "Jane"}, headers={"X-API-Key": ka})
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    with Session() as db:
        (ea,) = record_exposures(db, ta, "jane@acme.example.com", [ADOBE], VERIFIED)
        (eb,) = record_exposures(db, tb, "jane@acme.example.com", [ADOBE], VERIFIED)   # B has no such user
        db.commit()
        assert ea.user_id is not None and eb.user_id is None
        assert db.get(m.User, ea.user_id).tenant_id == ta
        assert {e.tenant_id for e in db.scalars(select(m.Exposure))} == {ta, tb}      # same facts, own rows


def test_the_default_source_is_inert_without_a_key(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    assert deps.get_breach_source() is None
    monkeypatch.setenv("HIBP_API_KEY", "k")
    assert deps.get_breach_source() is not None


# ---- recency adjusts the severity that the kind of data sets
NOW = __import__("datetime").datetime(2026, 12, 1, tzinfo=__import__("datetime").timezone.utc)


@pytest.mark.parametrize("classes,date,expected", [
    (["Passwords"], "2026-06-01", "high"),            # high stays high when recent
    (["Passwords"], "2015-01-01", "high"),            # a leaked password is never downgraded for age
    (["Passwords"], "2022-01-01", "high"),            # neither recent nor old: unchanged
    (["Usernames"], "2026-03-01", "high"),            # medium and recent: one step up
    (["Usernames"], "2015-01-01", "low"),             # medium and old: one step down
    (["Email addresses"], "2026-03-01", "medium"),    # low and recent: one step up
    (["Email addresses"], "2015-01-01", "low"),       # low stays low
    (["Passwords"], None, "high"),                    # unknown date: the data type alone decides
    (["Usernames"], "not-a-date", "medium"),
])
def test_recency_moves_severity_one_step(classes, date, expected):
    assert severity_for(classes, date, NOW) == expected
