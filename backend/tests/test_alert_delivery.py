import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.alerts import delivery
from app.alerts.model import FakeConnector, SendError
from app.security_core import findings as F
from app.security_core import notify
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

SLACK = {"kind": "slack", "name": "#sec", "min_severity": "high", "modules": ["keys", "cloud"], "config": {"webhook_url": "https://hooks.slack.com/services/T/B/x"}}
JIRA = {"kind": "jira", "name": "Board", "min_severity": "medium", "modules": ["keys"],
        "config": {"site_url": "https://acme.atlassian.net", "email": "b@acme.com", "api_token": "tok", "project_key": "SEC"}}


class Rig:
    def __init__(self, client, Session):
        self.client, self.Session = client, Session
        self.conn = FakeConnector()
        self.connectors = {k: self.conn for k in ("slack", "jira", "teams", "webhook", "servicenow", "zoho_desk")}
        main.app.dependency_overrides[deps.get_alert_connectors] = lambda: self.connectors

    def env(self, name):
        key = make_tenant(self.client, name)
        tid = tenant_id_of(self.Session, name)
        self.client.put(f"/admin/tenants/{tid}/plan", json={"plan": "pro"}, headers=ADMIN)
        e = type("E", (), {})()
        e.tid, e.admin, e.emp = tid, hdr(key, f"admin@{name}.com"), hdr(key, "emp@x.com")
        return e

    def add(self, e, body):
        r = self.client.post("/security/alerts/destinations", json=body, headers=e.admin)
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def finding(self, e, severity="high", module="keys", key="k1", title="Key unused for 90 days"):
        with self.Session() as db:
            f, _ = F.upsert_finding(db, e.tid, module, key, severity, title, "Old keys are a risk.\nSecond line.", "Rotate it")
            notify.queue_instant(db, e.tid, [f])
            db.commit()
            return f.id

    def deliveries(self, **kw):
        with self.Session() as db:
            q = select(m.AlertDelivery).order_by(m.AlertDelivery.id)
            for k, v in kw.items():
                q = q.where(getattr(m.AlertDelivery, k) == v)
            return [(r.status, r.reason, r.attempts, r.external_ref, r.destination_id, r.finding_id) for r in db.scalars(q)]

    def run(self, now=None):
        with self.Session() as db:
            return delivery.deliver_queued(db, self.connectors, now=now)


@pytest.fixture()
def rig(client, Session):
    return Rig(client, Session)


def test_a_matching_finding_is_delivered_with_titles_only(rig):
    e = rig.env("A")
    d = rig.add(e, SLACK)
    fid = rig.finding(e)
    assert rig.deliveries() == [("queued", None, 0, None, d, fid)]
    assert rig.run() == {"sent": 1, "failed": 0, "retry": 0, "waiting": 0}
    (cfg, alert), = rig.conn.sent
    assert cfg.kind == "slack" and cfg.secret == {"webhook_url": "https://hooks.slack.com/services/T/B/x"}
    assert (alert.severity, alert.title, alert.module, alert.why, alert.finding_id) == ("high", "Key unused for 90 days", "keys", "Old keys are a risk.", fid)
    assert "Rotate" not in repr(alert) and "tok" not in repr(cfg)
    assert rig.deliveries()[0][0] == "sent"
    with rig.Session() as db:
        events = [x.event for x in db.scalars(select(m.AuditLog))]
        assert "alert.sent" in events
        assert db.get(m.AlertDestination, d).last_ok_at is not None


def test_rules_decide_what_is_queued(rig):
    e = rig.env("A")
    slack = rig.add(e, SLACK)                                   # high+, keys/cloud
    jira = rig.add(e, JIRA)                                     # medium+, keys only
    paused = rig.add(e, SLACK | {"name": "paused"})
    rig.client.put(f"/security/alerts/destinations/{paused}/enabled", json={"enabled": False}, headers=e.admin)
    rig.finding(e, "medium", "keys", "m1")                      # only jira
    rig.finding(e, "low", "keys", "l1")                         # nobody
    rig.finding(e, "critical", "cloud", "c1")                   # only slack (module filter)
    rig.finding(e, "high", "leaks", "x1")                       # nobody (module not selected)
    got = sorted((d, f) for _, _, _, _, d, f in rig.deliveries())
    assert [d for d, _ in got] == sorted([jira, slack])


def test_one_message_per_finding_not_two_while_waiting(rig):
    e = rig.env("A")
    rig.add(e, SLACK)
    with rig.Session() as db:
        f, _ = F.upsert_finding(db, e.tid, "keys", "k", "high", "T")
        notify.queue_instant(db, e.tid, [f])
        notify.queue_instant(db, e.tid, [f])
        db.commit()
    assert len(rig.deliveries()) == 1


def test_ticket_reference_is_recorded_and_a_reopened_finding_gets_a_new_ticket(rig):
    e = rig.env("A")
    rig.add(e, JIRA)
    rig.finding(e, "high", "keys", "k")
    rig.run()
    assert rig.deliveries()[0][3] == "FAKE-1"
    with rig.Session() as db:                                   # fixed, then seen again
        assert F.mark_fixed(db, e.tid, "keys", "k")
        f, new = F.upsert_finding(db, e.tid, "keys", "k", "high", "Key unused for 90 days")
        assert new
        notify.queue_instant(db, e.tid, [f])
        db.commit()
    rig.run()
    assert [d[3] for d in rig.deliveries()] == ["FAKE-1", "FAKE-2"]


def test_temporary_failure_is_retried_with_a_wait_then_gives_up(rig, monkeypatch):
    monkeypatch.setenv("ALERT_MAX_ATTEMPTS", "3")
    e = rig.env("A")
    d = rig.add(e, SLACK)
    rig.finding(e)
    rig.conn.fail = ["timeout", "server_error", "timeout"]
    now = m.now()
    assert rig.run(now)["retry"] == 1
    assert rig.deliveries()[0][:3] == ("queued", "timeout", 1)
    assert rig.run(now)["retry"] == 1 and rig.deliveries()[0][2] == 1           # still waiting: not tried again yet
    assert rig.run(now + timedelta(minutes=2))["retry"] == 1 and rig.deliveries()[0][2] == 2
    assert rig.run(now + timedelta(hours=1))["failed"] == 1
    assert rig.deliveries()[0][:3] == ("failed", "timeout", 3)
    with rig.Session() as db:
        assert db.get(m.AlertDestination, d).last_error == "timeout"
        assert any(x.event == "alert.failed" and "timeout" in x.detail for x in db.scalars(select(m.AuditLog)))


def test_permanent_failure_stops_at_once_and_never_leaks_secrets(rig):
    e = rig.env("A")
    rig.add(e, JIRA)
    rig.finding(e)
    rig.conn.fail = ["auth_failed"]
    assert rig.run()["failed"] == 1
    assert rig.deliveries()[0][:3] == ("failed", "auth_failed", 1)
    with rig.Session() as db:
        text = " ".join(f"{x.event} {x.detail}" for x in db.scalars(select(m.AuditLog))) + " ".join(str(r.reason) for r in db.scalars(select(m.AlertDelivery)))
        assert "tok" not in text.replace("token", "")


def test_missing_connector_and_paused_destination_keep_alerts_waiting(rig):
    e = rig.env("A")
    d = rig.add(e, SLACK)
    rig.finding(e)
    rig.connectors.pop("slack")
    assert rig.run()["waiting"] == 1 and rig.deliveries()[0][0] == "queued"
    rig.connectors["slack"] = rig.conn
    rig.client.put(f"/security/alerts/destinations/{d}/enabled", json={"enabled": False}, headers=e.admin)
    assert rig.run()["waiting"] == 1
    rig.client.put(f"/security/alerts/destinations/{d}/enabled", json={"enabled": True}, headers=e.admin)
    assert rig.run()["sent"] == 1


def test_tenants_never_see_each_others_alerts(rig):
    a, b = rig.env("A"), rig.env("B")
    da = rig.add(a, SLACK)
    rig.add(b, SLACK | {"name": "b"})
    rig.finding(a, title="A only")
    rows = rig.deliveries()
    assert [r[4] for r in rows] == [da]
    rig.run()
    assert [al.title for _, al in rig.conn.sent] == ["A only"]
    assert rig.client.get(f"/security/alerts/destinations/{da}/deliveries", headers=b.admin).status_code == 404


def test_test_message_ticket_or_chat(rig):
    e = rig.env("A")
    d = rig.add(e, JIRA)
    r = rig.client.post(f"/security/alerts/destinations/{d}/test", headers=e.admin)
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["external_ref"] == "FAKE-1"
    assert rig.conn.sent[0][1].test is True and rig.conn.sent[0][1].finding_id is None
    assert rig.client.post(f"/security/alerts/destinations/{d}/test", headers=e.admin).status_code == 429       # not twice in a row
    lst = rig.client.get(f"/security/alerts/destinations/{d}/deliveries", headers=e.admin).json()
    assert lst[0]["mode"] == "test" and lst[0]["status"] == "sent"


def test_test_failure_is_reported_not_queued(rig):
    e = rig.env("A")
    d = rig.add(e, SLACK)
    rig.conn.fail = ["timeout"]
    r = rig.client.post(f"/security/alerts/destinations/{d}/test", headers=e.admin)
    assert r.json()["ok"] is False and r.json()["reason"] == "timeout"
    assert rig.deliveries()[0][0] == "failed"
    rig.connectors.pop("slack")
    d2 = rig.add(e, SLACK | {"name": "again"})
    r = rig.client.post(f"/security/alerts/destinations/{d2}/test", headers=e.admin)
    assert r.json()["ok"] is False and r.json()["reason"] == "not_available"


def test_test_requires_admin_and_own_tenant(rig):
    a, b = rig.env("A"), rig.env("B")
    d = rig.add(a, SLACK)
    assert rig.client.post(f"/security/alerts/destinations/{d}/test", headers=a.emp).status_code == 403
    assert rig.client.post(f"/security/alerts/destinations/{d}/test", headers=b.admin).status_code == 404


def test_removing_a_destination_removes_its_delivery_rows(rig):
    e = rig.env("A")
    d = rig.add(e, SLACK)
    rig.finding(e)
    rig.client.delete(f"/security/alerts/destinations/{d}", headers=e.admin)
    assert rig.deliveries() == []


def test_deliveries_list_shows_titles_and_codes_only(rig):
    e = rig.env("A")
    d = rig.add(e, SLACK)
    rig.finding(e)
    rig.conn.fail = ["rate_limited"]
    rig.run()
    row = rig.client.get(f"/security/alerts/destinations/{d}/deliveries", headers=e.admin).json()[0]
    assert row["title"] == "Key unused for 90 days" and row["reason"] == "rate_limited" and row["status"] == "queued"
    assert "webhook" not in json.dumps(row)


def test_unknown_error_codes_stop_at_once():
    assert SendError("rate_limited").retry and not SendError("auth_failed").retry and not SendError("whatever").retry
