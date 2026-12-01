from datetime import timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app import deps, main
from app import models as m
from app.domains import (
    DnsError,
    SystemDnsResolver,
    normalize_domain,
    recheck_verified,
    record_present,
)
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of


class FakeDns:
    def __init__(self):
        self.records: dict[str, list[str]] = {}
        self.fail = False
        self.queries: list[str] = []

    def txt(self, name):
        self.queries.append(name)
        if self.fail:
            raise DnsError("dns_unavailable")
        return list(self.records.get(name, []))


@pytest.fixture()
def dns(client):
    d = FakeDns()
    main.app.dependency_overrides[deps.get_dns] = lambda: d
    return d


def enable(client, Session, name="A"):
    key = make_tenant(client, name)
    tid = tenant_id_of(Session, name)
    assert client.put(f"/admin/tenants/{tid}/leaks", json={"enabled": True}, headers=ADMIN).status_code == 200
    return key, tid


def add(client, key, domain="acme.example.com", name="A"):
    return client.post("/security/domains", json={"domain": domain}, headers=hdr(key, f"admin@{name}.com"))


def publish(dns, d):
    dns.records[d["dns"]["record_name"]] = [d["dns"]["record_value"]]


# ---- name validation
@pytest.mark.parametrize("raw,expected", [
    ("Example.COM", "example.com"), (" acme.co.uk. ", "acme.co.uk"), ("mail.acme.io", "mail.acme.io"),
    ("xn--bcher-kva.de", "xn--bcher-kva.de"), ("a-b.example.org", "a-b.example.org"),
])
def test_domain_names_are_normalised(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "localhost", "intranet", "acme", "acme.local", "host.internal", "corp.lan", "foo.test",
    "1.2.3.4", "127.0.0.1", "[::1]", "http://acme.com", "acme.com/path", "acme.com:8080",
    "user@acme.com", "-acme.com", "acme-.com", "ac me.com", "acme..com", ".acme.com",
    "bücher.de", "a" * 64 + ".com", ("a." * 130) + "com", "acme.c", "acme.123", "ac\nme.com", "acme.com\r\nHost: evil",
    "gmail.com", "Outlook.com", "yahoo.com", "x.onion", "metadata.google.internal", None, 5,
])
def test_non_public_or_consumer_domains_are_refused(raw):
    assert normalize_domain(raw) is None


# ---- switching the module on
def test_module_switch_needs_the_admin_token_and_is_audited(client, Session):
    make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    url = f"/admin/tenants/{tid}/leaks"
    assert client.put(url, json={"enabled": True}).status_code == 401
    assert client.put(url, json={"enabled": True}, headers={"X-Admin-Token": "no"}).status_code == 401
    assert client.put("/admin/tenants/999/leaks", json={"enabled": True}, headers=ADMIN).status_code == 404
    client.put(url, json={"enabled": True}, headers=ADMIN)
    client.put(url, json={"enabled": True}, headers=ADMIN)       # idempotent
    client.put(url, json={"enabled": False}, headers=ADMIN)
    with Session() as db:
        events = [a.event for a in db.scalars(select(m.AuditLog)) if a.event.startswith("tenant.leaks")]
        assert events == ["tenant.leaks_enabled", "tenant.leaks_disabled"]


def test_a_tenant_admin_cannot_switch_it_on_themselves(client, Session):
    key = make_tenant(client, "A")
    tid = tenant_id_of(Session, "A")
    r = client.put(f"/admin/tenants/{tid}/leaks", json={"enabled": True}, headers=hdr(key, "admin@A.com"))
    assert r.status_code == 401


def test_nothing_works_until_the_module_is_enabled(client, Session, dns):
    key = make_tenant(client, "A")
    h = hdr(key, "admin@A.com")
    assert client.get("/security/domains", headers=h).status_code == 403
    assert client.post("/security/domains", json={"domain": "acme.example.com"}, headers=h).status_code == 403
    assert dns.queries == []


def test_only_tenant_admins_may_manage_domains(client, Session, dns):
    key, _ = enable(client, Session)
    for who in ("emp@x.com", "boss@x.com"):
        assert client.get("/security/domains", headers=hdr(key, who)).status_code == 403
        assert client.post("/security/domains", json={"domain": "acme.example.com"},
                           headers=hdr(key, who)).status_code == 403


# ---- adding and verifying
def test_adding_returns_exact_dns_instructions(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    assert d["status"] == "pending" and d["domain"] == "acme.example.com"
    assert d["dns"]["record_type"] == "TXT"
    assert d["dns"]["record_name"] == "_it-helpdesk-verify.acme.example.com"
    assert d["dns"]["record_value"].startswith("it-helpdesk-verify=") and len(d["dns"]["record_value"]) > 40
    d2 = add(client, key, "other.example.com").json()
    assert d2["dns"]["record_value"] != d["dns"]["record_value"]          # a fresh token each
    assert add(client, key).status_code == 409                            # already added


@pytest.mark.parametrize("bad", ["localhost", "1.2.3.4", "gmail.com", "http://acme.com", ""])
def test_bad_domains_are_refused_when_adding(client, Session, dns, bad):
    key, _ = enable(client, Session)
    assert add(client, key, bad).status_code == 422
    with Session() as db:
        assert db.scalars(select(m.VerifiedDomain)).all() == []


def test_domain_limit(client, Session, dns):
    key, _ = enable(client, Session)
    for i in range(20):
        assert add(client, key, f"d{i}.example.org").status_code == 201
    assert add(client, key, "one-too-many.example.org").status_code == 409


def test_verification_succeeds_only_with_the_exact_record(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    h = hdr(key, "admin@A.com")
    url = f"/security/domains/{d['id']}/verify"

    def back_off():  # let the throttle pass between attempts
        with Session() as db:
            db.get(m.VerifiedDomain, d["id"]).last_checked_at = m.now() - timedelta(minutes=5)
            db.commit()
    assert client.post(url, headers=h).json() == {"detail": "record_not_found"}
    for wrong in (["it-helpdesk-verify=" + "0" * 48], [d["dns"]["record_value"] + "x"],
                  ["x" + d["dns"]["record_value"]], [d["dns"]["record_value"].upper()], [""]):
        back_off()
        dns.records[d["dns"]["record_name"]] = wrong
        assert client.post(url, headers=h).status_code == 422
    back_off()
    dns.records[d["dns"]["record_name"]] = ["unrelated", f'"{d["dns"]["record_value"]}"']
    r = client.post(url, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "verified" and "dns" not in r.json()
    with Session() as db:
        assert "domain.verified" in [a.event for a in db.scalars(select(m.AuditLog))]
    assert dns.queries[0] == "_it-helpdesk-verify.acme.example.com"


def test_a_dns_outage_is_reported_not_treated_as_failure(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    dns.fail = True
    assert client.post(f"/security/domains/{d['id']}/verify", headers=hdr(key, "admin@A.com")).status_code == 503
    with Session() as db:
        assert db.get(m.VerifiedDomain, d["id"]).status == "pending"


def test_checks_are_throttled(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    h = hdr(key, "admin@A.com")
    assert client.post(f"/security/domains/{d['id']}/verify", headers=h).status_code == 422
    n = len(dns.queries)
    assert client.post(f"/security/domains/{d['id']}/verify", headers=h).status_code == 429
    assert len(dns.queries) == n                                       # no DNS query was made


def test_verified_domains_are_not_rechecked_by_the_endpoint(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    publish(dns, d)
    client.post(f"/security/domains/{d['id']}/verify", headers=hdr(key, "admin@A.com"))
    n = len(dns.queries)
    assert client.post(f"/security/domains/{d['id']}/verify", headers=hdr(key, "admin@A.com")).json()["status"] == "verified"
    assert len(dns.queries) == n


# ---- ownership is exclusive
def verify_now(client, Session, key, d, dns, name="A"):
    publish(dns, d)
    with Session() as db:
        db.get(m.VerifiedDomain, d["id"]).last_checked_at = None
        db.commit()
    return client.post(f"/security/domains/{d['id']}/verify", headers=hdr(key, f"admin@{name}.com"))


def test_a_domain_verified_by_one_tenant_cannot_be_verified_by_another(client, Session, dns):
    ka, _ = enable(client, Session, "A")
    kb, _ = enable(client, Session, "B")
    da = add(client, ka, name="A").json()
    assert verify_now(client, Session, ka, da, dns).json()["status"] == "verified"
    db_ = add(client, kb, name="B").json()              # B may add it (and gets its own token) ...
    r = verify_now(client, Session, kb, db_, dns, "B")  # ... but even a valid-looking record is refused
    assert r.status_code == 409 and r.json() == {"detail": "this domain is not available"}
    with Session() as s:
        assert [d.status for d in s.scalars(select(m.VerifiedDomain).order_by(m.VerifiedDomain.id))] == ["verified", "pending"]
    # once A releases it, B can prove ownership
    assert client.delete(f"/security/domains/{da['id']}", headers=hdr(ka, "admin@A.com")).status_code == 200
    assert verify_now(client, Session, kb, db_, dns, "B").json()["status"] == "verified"


def test_the_database_itself_refuses_two_verified_owners(client, Session, dns):
    _, ta = enable(client, Session, "A")
    _, tb = enable(client, Session, "B")
    with Session() as db:
        db.add(m.VerifiedDomain(tenant_id=ta, domain="x.example.com", token="t1", status="verified"))
        db.commit()
        db.add(m.VerifiedDomain(tenant_id=tb, domain="x.example.com", token="t2", status="verified"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        db.add(m.VerifiedDomain(tenant_id=tb, domain="x.example.com", token="t3", status="pending"))
        db.commit()                                          # pending claims are fine


def test_tenants_cannot_see_or_touch_each_others_domains(client, Session, dns):
    ka, _ = enable(client, Session, "A")
    kb, _ = enable(client, Session, "B")
    da = add(client, ka, name="A").json()
    assert client.get("/security/domains", headers=hdr(kb, "admin@B.com")).json() == []
    assert client.post(f"/security/domains/{da['id']}/verify", headers=hdr(kb, "admin@B.com")).status_code == 404
    assert client.delete(f"/security/domains/{da['id']}", headers=hdr(kb, "admin@B.com")).status_code == 404
    assert dns.queries == []
    assert client.get("/security/domains", headers=hdr(ka, "admin@A.com")).json()[0]["id"] == da["id"]


def test_removing_a_domain_is_audited(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    assert client.delete(f"/security/domains/{d['id']}", headers=hdr(key, "admin@A.com")).json() == {"deleted": True}
    assert client.delete(f"/security/domains/{d['id']}", headers=hdr(key, "admin@A.com")).status_code == 404
    with Session() as db:
        assert {"domain.added", "domain.removed"} <= {a.event for a in db.scalars(select(m.AuditLog))}


# ---- the daily re-check
def test_a_removed_record_stops_scanning_a_transient_outage_does_not(client, Session, dns):
    key, tid = enable(client, Session)
    d = add(client, key).json()
    verify_now(client, Session, key, d, dns)
    with Session() as db:
        dom = db.get(m.VerifiedDomain, d["id"])
        dns.fail = True
        assert recheck_verified(db, dom, dns) is True and dom.status == "verified"   # outage: keep
        dns.fail = False
        assert recheck_verified(db, dom, dns) is True
        dns.records.clear()                                                           # record removed
        assert recheck_verified(db, dom, dns) is False and dom.status == "unverified"
        assert "domain.unverified" in [a.event for a in db.scalars(select(m.AuditLog))]
    publish(dns, d)
    assert client.get("/security/domains", headers=hdr(key, "admin@A.com")).json()[0]["status"] == "unverified"


def test_record_present_requires_an_exact_match(dns):
    dom = m.VerifiedDomain(tenant_id=1, domain="a.example.com", token="abc")
    dns.records["_it-helpdesk-verify.a.example.com"] = ["it-helpdesk-verify=abc "]
    assert record_present(dns, dom)
    dns.records["_it-helpdesk-verify.a.example.com"] = ["it-helpdesk-verify=abcd"]
    assert not record_present(dns, dom)


def test_system_resolver_turns_failures_into_dns_error(monkeypatch):
    import dns.resolver

    def boom(self, *a, **k):
        raise dns.resolver.NoNameservers()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", boom)
    with pytest.raises(DnsError):
        SystemDnsResolver().txt("_it-helpdesk-verify.a.example.com")

    def gone(self, *a, **k):
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", gone)
    assert SystemDnsResolver().txt("_it-helpdesk-verify.a.example.com") == []


# ---- the verification token expires after a week
def age_domain(Session, days):
    with Session() as db:
        d = db.scalar(select(m.VerifiedDomain))
        d.created_at = m.now() - timedelta(days=days)
        db.commit()


def test_an_old_unused_token_is_refused_until_it_is_renewed(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    assert d["token_expired"] is False and d["token_expires_at"]
    age_domain(Session, 8)
    h = hdr(key, "admin@A.com")
    assert client.get("/security/domains", headers=h).json()[0]["token_expired"] is True
    publish(dns, d)                                                          # the right record, but the token is too old
    r = client.post(f"/security/domains/{d['id']}/verify", headers=h)
    assert r.status_code == 410 and r.json()["detail"] == "token_expired" and dns.queries == []      # refused before any DNS lookup
    new = client.post(f"/security/domains/{d['id']}/renew", headers=h).json()
    assert new["token_expired"] is False and new["dns"]["record_value"] != d["dns"]["record_value"]
    assert client.post(f"/security/domains/{d['id']}/verify", headers=h).status_code == 422            # the old record no longer matches
    publish(dns, new)
    with Session() as db:
        db.execute(update(m.VerifiedDomain).values(last_checked_at=None))                 # skip the 30 second throttle
        db.commit()
    assert client.post(f"/security/domains/{d['id']}/verify", headers=h).json()["status"] == "verified"
    with Session() as db:
        assert "domain.token_renewed" in {a.event for a in db.scalars(select(m.AuditLog))}


def test_a_verified_domain_never_expires_and_cannot_be_renewed(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    publish(dns, d)
    h = hdr(key, "admin@A.com")
    assert client.post(f"/security/domains/{d['id']}/verify", headers=h).json()["status"] == "verified"
    age_domain(Session, 400)
    out = client.get("/security/domains", headers=h).json()[0]
    assert out["status"] == "verified" and "token_expired" not in out
    assert client.post(f"/security/domains/{d['id']}/renew", headers=h).status_code == 409
    with Session() as db:
        assert recheck_verified(db, db.scalar(select(m.VerifiedDomain)), dns) is True           # re-proven by the record, not by the token's age


def test_renew_is_admin_only_module_gated_and_tenant_isolated(client, Session, dns):
    key, _ = enable(client, Session)
    d = add(client, key).json()
    other, _ = enable(client, Session, "B")
    assert client.post(f"/security/domains/{d['id']}/renew", headers=hdr(key, "emp@x.com")).status_code == 403
    assert client.post(f"/security/domains/{d['id']}/renew", headers=hdr(other, "admin@B.com")).status_code == 404
    assert client.post(f"/security/domains/{d['id']}/renew").status_code in (401, 403)
