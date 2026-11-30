import json

import pytest
from sqlalchemy import select

from app import deps, jobs, main
from app import models as m
from app.breach import Breach
from app.domains import VALUE_PREFIX
from app.integrations import ProviderError
from app.leaks import scan_all
from tests.conftest import ADMIN, BOT, hdr, make_tenant, register_workspace, tenant_id_of
from tests.fake_breach import FakeBreachSource
from tests.test_domains import FakeDns

ADOBE = Breach("Adobe", "2013-10-04", ("Email addresses", "Passwords", "Password hints"))
LINKEDIN = Breach("LinkedIn", "2012-05-05", ("Email addresses", "Passwords"))
HINTS = Breach("HintsOnly", "2020-01-01", ("Email addresses", "Password hints"))
SPAM = Breach("SpamList", "2021-01-01", ("Email addresses",))
D = "acme.example.com"


class Env:
    def __init__(self, client, Session, name="A", domain=D, enable=True):
        self.client, self.Session, self.name = client, Session, name
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        self.domain = domain
        if enable:
            client.put(f"/admin/tenants/{self.tid}/leaks", json={"enabled": True}, headers=ADMIN)
        self.dns, self.src = FakeDns(), FakeBreachSource()
        self.admin = hdr(self.key, f"admin@{name}.com")

    def user(self, local, manager="boss@x.com", domain=None):
        r = self.client.post("/users", headers={"X-API-Key": self.key}, json={
            "email": f"{local}@{domain or self.domain}", "name": local.title(), "manager_email": manager})
        assert r.status_code == 201, r.text
        return f"{local}@{domain or self.domain}"

    def verify(self, domain=None):
        d = domain or self.domain
        with self.Session() as db:
            row = m.VerifiedDomain(tenant_id=self.tid, domain=d, token=f"tok-{d}", status="verified")
            db.add(row)
            db.commit()
        self.dns.records[f"_it-helpdesk-verify.{d}"] = [VALUE_PREFIX + f"tok-{d}"]

    def scan(self, **kw):
        with self.Session() as db:
            return scan_all(db, self.src, self.dns, **kw)

    def rows(self, model):
        with self.Session() as db:
            return db.scalars(select(model).order_by(model.id)).all()


@pytest.fixture()
def env(client, Session):
    e = Env(client, Session)
    e.verify()
    e.jane, e.joe = e.user("jane"), e.user("joe")
    return e


# ---- the happy path and what it creates
def test_scan_records_exposures_and_raises_one_alert_per_person(env):
    env.src.by_email[env.jane] = [ADOBE, LINKEDIN]
    s = env.scan()
    assert (s["tenants"], s["lookups"], s["new_exposures"], s["alerts"], s["errors"]) == (1, 2, 2, 1, 0)
    ex = env.rows(m.Exposure)
    assert {(e.email, e.breach_name, e.severity, e.status) for e in ex} == {
        (env.jane, "Adobe", "high", "new"), (env.jane, "LinkedIn", "high", "new")}
    assert all(e.alerted_at is not None and e.user_id for e in ex)
    (t,) = env.rows(m.Ticket)
    assert t.category == "security_alert" and t.status == "escalated"
    assert env.jane in t.text and "Adobe" in t.text and "Passwords were exposed in 2" in t.text
    with env.Session() as db:
        admin = db.scalar(select(m.User).where(m.User.email == f"admin@{env.name}.com".lower()))
        assert t.requester_id == admin.id                       # not the affected employee
        notes = db.scalars(select(m.Notification)).all()
        assert [(n.event, n.user_id) for n in notes] == [("exposure_alert", admin.id)]
        assert env.jane in notes[0].detail and "worst severity high" in notes[0].detail
        assert db.scalar(select(m.User).where(m.User.email == env.jane)).leak_last_checked_at is not None


def test_a_second_scan_changes_nothing_a_new_breach_alerts_only_for_itself(env):
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    s = env.scan()
    assert (s["new_exposures"], s["alerts"]) == (0, 0)
    assert len(env.rows(m.Ticket)) == 1 and len(env.rows(m.Notification)) == 1
    env.src.by_email[env.jane] = [ADOBE, SPAM]
    s = env.scan()
    assert (s["new_exposures"], s["alerts"]) == (1, 1)
    assert [e.breach_name for e in env.rows(m.Exposure)] == ["Adobe", "SpamList"]
    assert "SpamList" in env.rows(m.Ticket)[1].text and "Passwords were exposed" not in env.rows(m.Ticket)[1].text


def test_audit_trail(env):
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    events = [a.event for a in env.rows(m.AuditLog)]
    assert {"exposure.recorded", "ticket.created"} <= set(events)


# ---- only verified domains of enabled tenants are ever looked up
def test_only_addresses_on_verified_domains_are_looked_up(env):
    env.user("sam", domain="other.example.org")                 # an employee on an unverified domain
    env.scan()
    assert sorted(env.src.email_calls) == [env.jane, env.joe]   # not sam, not admin@A.com, not boss@x.com


def test_modules_that_are_off_or_unverified_are_never_scanned(client, Session):
    off = Env(client, Session, "A", enable=False)
    off.verify()
    off.user("jane")
    pending = Env(client, Session, "B")
    pending.user("jane")
    with Session() as db:
        db.add(m.VerifiedDomain(tenant_id=pending.tid, domain=D + ".pending", token="t", status="pending"))
        db.commit()
    src = FakeBreachSource()
    with Session() as db:
        assert scan_all(db, src, FakeDns())["lookups"] == 0
    assert src.email_calls == [] and src.domain_calls == []


def test_a_domain_whose_dns_proof_disappeared_stops_being_scanned(env):
    env.src.by_email[env.jane] = [ADOBE]
    env.dns.records.clear()
    s = env.scan()
    assert (s["domains_lost"], s["lookups"], s["new_exposures"]) == (1, 0, 0)
    assert env.src.email_calls == []
    assert env.rows(m.VerifiedDomain)[0].status == "unverified"
    assert env.scan()["domains_checked"] == 0                    # and it stays out until re-verified


def test_a_dns_outage_does_not_stop_scanning(env):
    env.src.by_email[env.jane] = [ADOBE]
    env.dns.fail = True
    s = env.scan()
    assert s["domains_lost"] == 0 and s["new_exposures"] == 1


# ---- budget, fairness and failures
def test_budget_limits_lookups_and_the_next_run_continues_with_the_others(env):
    env.src.by_email[env.joe] = [ADOBE]
    s = env.scan(budget=1)
    assert (s["lookups"], s["stopped"]) == (1, "budget_exhausted")
    first = list(env.src.email_calls)
    env.scan(budget=1)
    assert sorted(env.src.email_calls) == [env.jane, env.joe] and env.src.email_calls[1] != first[0]
    assert len(env.rows(m.Exposure)) == 1                        # joe was reached on the second run


@pytest.mark.parametrize("reason", ["auth", "rate_limited"])
def test_a_provider_wide_problem_stops_the_run_cleanly(env, reason):
    env.src.fail = reason
    s = env.scan()
    assert s["stopped"] == reason and s["errors"] == 1 and s["new_exposures"] == 0
    assert env.rows(m.Exposure) == [] and len(env.src.email_calls) == 1     # did not hammer the API


def test_one_failing_address_does_not_block_the_rest(env):
    env.src.fail_emails[env.jane] = "unavailable"
    env.src.by_email[env.joe] = [ADOBE]
    s = env.scan()
    assert (s["errors"], s["new_exposures"], s["stopped"]) == (1, 1, None)
    with env.Session() as db:   # the failed address is retried first next time
        assert db.scalar(select(m.User).where(m.User.email == env.jane)).leak_last_checked_at is None


def test_repeated_failures_stop_the_run(env):
    for i in range(6):
        env.user(f"u{i}")
    env.src.fail = "unavailable"
    s = env.scan()
    assert s["stopped"] == "source_unavailable" and s["errors"] == 5


def test_pacing_is_applied_between_lookups(env):
    sleeps = []
    env.scan(pace=1.6, sleep=sleeps.append)
    assert sleeps == [1.6, 1.6]


# ---- domain mode
def test_domain_mode_uses_one_search_and_caches_breach_details(env, monkeypatch):
    monkeypatch.setenv("LEAKS_MODE", "domain")
    env.src.by_domain[D] = {"jane": ["Adobe", "LinkedIn"], "joe": ["Adobe"], "ghost": ["Adobe"]}
    env.src.details = {"Adobe": ADOBE, "LinkedIn": LINKEDIN}
    s = env.scan()
    assert env.src.domain_calls == [D] and env.src.email_calls == []
    assert s["new_exposures"] == 4 and s["alerts"] == 3          # jane, joe, and an address we don't know
    assert {e.email for e in env.rows(m.Exposure)} == {env.jane, env.joe, f"ghost@{D}"}


# ---- tenant isolation
def test_each_tenant_only_sees_its_own_exposures_and_alerts(client, Session):
    a = Env(client, Session, "A", "acme.example.com")
    b = Env(client, Session, "B", "globex.example.net")
    for e in (a, b):
        e.verify()
        e.user("jane")
    a.src = b.src = FakeBreachSource()
    a.src.by_email["jane@acme.example.com"] = [ADOBE]
    with Session() as db:
        scan_all(db, a.src, a.dns | b.dns if False else _merge(a.dns, b.dns))
    assert {e.tenant_id for e in a.rows(m.Exposure)} == {a.tid}
    notes = a.rows(m.Notification)
    with Session() as db:
        owners = {db.get(m.User, n.user_id).tenant_id for n in notes}
    assert owners == {a.tid}
    assert client.get("/security/exposures", headers=b.admin).json() == []
    assert len(client.get("/security/exposures", headers=a.admin).json()) == 1
    assert sorted(a.src.email_calls) == ["jane@acme.example.com", "jane@globex.example.net"]


def _merge(*dnss):
    out = FakeDns()
    for d in dnss:
        out.records.update(d.records)
    return out


# ---- who is told
def test_employees_are_told_only_when_the_tenant_allows_it(env):
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    assert not any(n.event == "exposure_alert_user" for n in env.rows(m.Notification))
    assert client_tickets(env, env.jane) == []                    # and they cannot see the ticket

    env.client.put("/security/settings", headers=env.admin,
                   json={"notify_users": True, "auto_reset": False, "revoke_sessions": False})
    env.src.by_email[env.jane] = [ADOBE, LINKEDIN]
    env.scan()
    with env.Session() as db:
        jane = db.scalar(select(m.User).where(m.User.email == env.jane))
        mine = [n for n in db.scalars(select(m.Notification)) if n.user_id == jane.id]
    assert [n.event for n in mine] == ["exposure_alert_user"] and "LinkedIn" in mine[0].detail
    assert len(client_tickets(env, env.jane)) == 1


def client_tickets(env, email):
    r = env.client.get("/tickets", headers=hdr(env.key, email))
    return r.json() if r.status_code == 200 else []


# ---- the opt-in reset flow
def configure(env, **kw):
    body = {"notify_users": False, "auto_reset": True, "revoke_sessions": False, **kw}
    assert env.client.put("/security/settings", headers=env.admin, json=body).status_code == 200


def actions(env):
    return env.rows(m.ActionRequest)


def test_no_reset_request_unless_the_tenant_opted_in(env):
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    assert actions(env) == [] and env.rows(m.Ticket)[0].status == "escalated"


def test_opt_in_creates_a_manager_approved_reset_for_password_exposures(env, provider):
    configure(env)
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    (a,) = actions(env)
    with env.Session() as db:
        users = {u.id: u.email for u in db.scalars(select(m.User))}
    assert a.action_type == "password_reset" and users[a.target_user_id] == env.jane
    assert users[a.approver_id] == "boss@x.com" and a.status == "pending"
    assert json.loads(a.params) == {"reason": "leak_alert", "revoke_sessions": False}
    assert env.rows(m.Ticket)[0].status == "waiting_approval"
    assert provider.sent == [] and provider.revoked == []               # nothing happens until approved
    note = [n for n in env.rows(m.Notification) if n.event == "approval_requested"]
    assert len(note) == 1 and note[0].action_id == a.id


def test_only_password_level_exposures_trigger_a_reset_request(env):
    configure(env)
    env.src.by_email[env.jane] = [HINTS]
    env.src.by_email[env.joe] = [SPAM]
    env.scan()
    assert actions(env) == [] and len(env.rows(m.Ticket)) == 2


def test_no_manager_means_alert_only(env):
    configure(env)
    lone = env.user("lone", manager=None)
    env.src.by_email[lone] = [ADOBE]
    env.scan()
    assert actions(env) == []


def test_the_approver_decides_and_the_reset_is_applied_without_revoking_by_default(env, provider):
    configure(env)
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    aid = actions(env)[0].id
    assert env.client.post(f"/actions/{aid}/decision", json={"approve": True},
                           headers=hdr(env.key, env.jane)).status_code == 403      # the user themselves: no
    r = env.client.post(f"/actions/{aid}/decision", json={"approve": True}, headers=hdr(env.key, "boss@x.com"))
    assert r.json()["status"] == "done"
    assert provider.sent == [env.jane] and provider.revoked == []


def test_with_the_extra_opt_in_approval_also_signs_the_user_out_everywhere(env, provider):
    configure(env, revoke_sessions=True)
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    assert json.loads(actions(env)[0].params)["revoke_sessions"] is True
    assert provider.revoked == []                                               # still nothing before approval
    env.client.post(f"/actions/{actions(env)[0].id}/decision", json={"approve": True}, headers=hdr(env.key, "boss@x.com"))
    assert provider.sent == [env.jane] and provider.revoked == [env.jane]


def test_if_signing_out_fails_the_action_fails_and_goes_to_a_human(env, provider):
    configure(env, revoke_sessions=True)
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    provider.revoke_sessions = lambda email: (_ for _ in ()).throw(ProviderError("graph_403"))
    r = env.client.post(f"/actions/{actions(env)[0].id}/decision", json={"approve": True}, headers=hdr(env.key, "boss@x.com"))
    assert r.json()["status"] == "failed"
    assert env.rows(m.Ticket)[0].status == "escalated"
    assert "graph_403" in [a for a in env.rows(m.AuditLog) if a.event == "action.failed"][0].detail


def test_the_reason_reaches_the_approval_screens_and_the_bots(env):
    configure(env, revoke_sessions=True)
    register_workspace(env.client, env.tid, "T_LEAK")
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    pending = env.client.get("/actions/pending", headers=hdr(env.key, "boss@x.com")).json()
    assert pending[0]["reason"] == "leak_alert" and pending[0]["revoke_sessions"] is True
    feed = [n for n in env.client.get("/bot/notifications", headers=BOT).json() if n["event"] == "approval_requested"]
    assert feed[0]["reason"] == "leak_alert" and feed[0]["revoke_sessions"] is True


# ---- settings endpoints
def test_settings_need_the_module_and_an_admin_and_are_audited(env, client, Session):
    h = env.admin
    assert client.get("/security/settings", headers=h).json() == {
        "notify_users": False, "auto_reset": False, "revoke_sessions": False}
    assert client.put("/security/settings", headers=h, json={"auto_reset": True}).json()["auto_reset"] is True
    assert client.put("/security/settings", headers=h, json={"revoke_sessions": True}).status_code == 422
    assert client.get("/security/settings", headers=hdr(env.key, "emp@x.com")).status_code == 403
    off = Env(client, Session, "B", enable=False)
    assert client.get("/security/settings", headers=off.admin).status_code == 403
    assert [a.event for a in env.rows(m.AuditLog)].count("leaks.settings_changed") == 1


def test_settings_do_not_leak_between_tenants(client, Session):
    a, b = Env(client, Session, "A"), Env(client, Session, "B")
    client.put("/security/settings", headers=a.admin, json={"notify_users": True})
    assert client.get("/security/settings", headers=b.admin).json()["notify_users"] is False


# ---- exposure endpoints
def test_exposures_list_filter_page_and_acknowledge(env, client):
    env.src.by_email[env.jane] = [ADOBE, HINTS, SPAM]
    env.scan()
    r = client.get("/security/exposures", headers=env.admin)
    assert len(r.json()) == 3 and r.headers["X-Total-Count"] == "3"
    first = r.json()[0]
    assert set(first) == {"id", "email", "breach", "breach_date", "data_classes", "severity", "status", "first_seen_at"}
    assert [e["severity"] for e in client.get("/security/exposures", params={"severity": "high"}, headers=env.admin).json()] == ["high"]
    assert client.get("/security/exposures", params={"limit": 2, "offset": 2}, headers=env.admin).json()[0]["breach"] == "Adobe"
    for bad in ({"severity": "x"}, {"status": "x"}, {"limit": 0}, {"limit": 500}, {"offset": -1}):
        assert client.get("/security/exposures", params=bad, headers=env.admin).status_code == 422
    eid = r.json()[0]["id"]
    assert client.post(f"/security/exposures/{eid}/acknowledge", headers=env.admin).json()["status"] == "acknowledged"
    client.post(f"/security/exposures/{eid}/acknowledge", headers=env.admin)
    assert [a.event for a in env.rows(m.AuditLog)].count("exposure.acknowledged") == 1
    assert len(client.get("/security/exposures", params={"status": "new"}, headers=env.admin).json()) == 2


def test_exposures_are_invisible_to_other_tenants_and_non_admins(env, client, Session):
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    other = Env(client, Session, "B")
    eid = env.rows(m.Exposure)[0].id
    assert client.get("/security/exposures", headers=other.admin).json() == []
    assert client.post(f"/security/exposures/{eid}/acknowledge", headers=other.admin).status_code == 404
    for who in ("emp@x.com", env.jane):
        assert client.get("/security/exposures", headers=hdr(env.key, who)).status_code == 403
    assert env.rows(m.Exposure)[0].status == "new"


def test_the_alert_ticket_is_visible_to_admins_in_the_normal_list(env, client):
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    r = client.get("/tickets", params={"category": "security_alert"}, headers=env.admin)
    assert len(r.json()) == 1 and "Security alert" in r.json()[0]["text"]


# ---- running it
def test_admin_trigger_needs_the_token_and_a_configured_source(env, client):
    assert client.post("/admin/leaks/run").status_code == 401
    assert client.post("/admin/leaks/run", headers=ADMIN).status_code == 503     # no HIBP key configured
    env.src.by_email[env.jane] = [ADOBE]
    main.app.dependency_overrides[deps.get_breach_source] = lambda: env.src
    main.app.dependency_overrides[deps.get_dns] = lambda: env.dns
    out = client.post("/admin/leaks/run", headers=ADMIN).json()
    assert out["new_exposures"] == 1 and out["alerts"] == 1


def test_cli_job(env, monkeypatch, capsys):
    monkeypatch.setattr(jobs, "SessionLocal", env.Session)
    monkeypatch.setattr(jobs, "get_breach_source", lambda: None)
    assert jobs.main(["leaks"]) == 1
    env.src.by_email[env.jane] = [ADOBE]
    monkeypatch.setattr(jobs, "get_breach_source", lambda: env.src)
    monkeypatch.setattr(jobs, "get_dns", lambda: env.dns)
    monkeypatch.setenv("LEAKS_PACE_SECONDS", "0")
    assert jobs.main(["leaks"]) == 0 and "'new_exposures': 1" in capsys.readouterr().out
    assert jobs.main(["nope"]) == 2


def test_queue_interface(monkeypatch):
    from app import queue
    q = queue.InlineQueue()
    monkeypatch.setattr(queue, "run_leak_scan", lambda: {"ok": 1}, raising=True)
    assert q.enqueue(queue.run_leak_scan) == "inline" and q.ran == ["<lambda>"]
    monkeypatch.delenv("REDIS_URL", raising=False)
    with pytest.raises(RuntimeError):
        queue.RqQueue()
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.undo()
    assert queue.run_leak_scan() == {"skipped": "no breach data source configured"}
