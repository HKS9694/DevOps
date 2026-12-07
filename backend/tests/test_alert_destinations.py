import json
import logging

import pytest
from sqlalchemy import select

from app import crypto
from app import models as m
from app.alerts import destinations as D
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

TOKEN = "jira-api-token-that-must-never-leak"
HOOK = "https://hooks.slack.com/services/T000/B000/secret-part-of-the-hook"
JIRA = {"kind": "jira", "name": "Security board", "min_severity": "high", "modules": ["cloud"],
        "config": {"site_url": "https://acme.atlassian.net", "email": "bot@acme.com", "api_token": TOKEN, "project_key": "SEC"}}
SLACK = {"kind": "slack", "name": "#security", "min_severity": "critical", "modules": ["cloud", "keys"], "config": {"webhook_url": HOOK}}


class Env:
    def __init__(self, client, Session, name, plan="pro"):
        key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)
        self.admin, self.emp = hdr(key, f"admin@{name}.com"), hdr(key, "emp@x.com")


@pytest.fixture()
def a(client, Session):
    return Env(client, Session, "A")


@pytest.fixture()
def b(client, Session):
    return Env(client, Session, "B")


def add(client, e, body=None):
    return client.post("/security/alerts/destinations", json=body or JIRA, headers=e.admin)


def test_add_list_and_secrets_are_encrypted_and_never_returned(client, Session, a, caplog):
    caplog.set_level(logging.DEBUG)
    r = add(client, a)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["config"] == {"site_url": "https://acme.atlassian.net", "email": "bot@acme.com", "project_key": "SEC", "issue_type": "Task"}
    assert d["secrets_set"] == {"api_token": True} and TOKEN not in r.text
    lst = client.get("/security/alerts/destinations", headers=a.admin)
    assert lst.status_code == 200 and TOKEN not in lst.text
    body = lst.json()
    assert [x["id"] for x in body["destinations"]] == [d["id"]] and {k["key"] for k in body["kinds"]} == set(D.KINDS)
    assert "cloud" in body["modules"] and body["severities"] == ["low", "medium", "high", "critical"]
    with Session() as db:
        row = db.get(m.AlertDestination, d["id"])
        assert TOKEN not in row.secret_enc and TOKEN not in row.public_json
        assert json.loads(crypto.decrypt(row.secret_enc))["api_token"] == TOKEN
        audit_text = " ".join(f"{x.event} {x.detail}" for x in db.scalars(select(m.AuditLog)))
        assert "alert_destination.added" in audit_text and TOKEN not in audit_text
    assert TOKEN not in caplog.text


def test_webhook_signing_secret_is_shown_once(client, Session, a):
    r = add(client, a, {"kind": "webhook", "name": "n8n", "modules": ["cloud"], "config": {"url": "https://hooks.example.com/in"}})
    assert r.status_code == 201 and len(r.json()["signing_secret"]) >= 32
    sid = r.json()["signing_secret"]
    assert sid not in client.get("/security/alerts/destinations", headers=a.admin).text
    put = client.put(f"/security/alerts/destinations/{r.json()['id']}", headers=a.admin,
                     json={"kind": "webhook", "name": "n8n 2", "modules": ["cloud"], "config": {"url": "https://hooks.example.com/in2"}})
    assert put.status_code == 200 and "signing_secret" not in put.json()
    with Session() as db:
        assert json.loads(crypto.decrypt(db.get(m.AlertDestination, r.json()["id"]).secret_enc))["signing_secret"] == sid      # kept on update


def test_update_keeps_a_blank_secret_and_replaces_a_new_one(client, Session, a):
    did = add(client, a).json()["id"]
    body = dict(JIRA, name="Renamed", min_severity="critical", config=dict(JIRA["config"], api_token="", project_key="OPS"))
    r = client.put(f"/security/alerts/destinations/{did}", json=body, headers=a.admin)
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "Renamed" and r.json()["config"]["project_key"] == "OPS" and r.json()["min_severity"] == "critical"
    with Session() as db:
        assert json.loads(crypto.decrypt(db.get(m.AlertDestination, did).secret_enc))["api_token"] == TOKEN
    new = "a-different-token-value"
    r = client.put(f"/security/alerts/destinations/{did}", json=dict(JIRA, config=dict(JIRA["config"], api_token=new)), headers=a.admin)
    assert r.status_code == 200 and new not in r.text
    with Session() as db:
        assert json.loads(crypto.decrypt(db.get(m.AlertDestination, did).secret_enc))["api_token"] == new
        events = [(x.event, x.detail) for x in db.scalars(select(m.AuditLog))]
        assert ("alert_destination.secret_replaced", "api_token") in events and not any(new in (d or "") for _, d in events)


def test_pause_resume_and_remove_are_audited(client, Session, a):
    did = add(client, a, SLACK).json()["id"]
    r = client.put(f"/security/alerts/destinations/{did}/enabled", json={"enabled": False}, headers=a.admin)
    assert r.json()["enabled"] is False
    client.put(f"/security/alerts/destinations/{did}/enabled", json={"enabled": True}, headers=a.admin)
    assert client.delete(f"/security/alerts/destinations/{did}", headers=a.admin).json() == {"removed": True}
    assert client.get("/security/alerts/destinations", headers=a.admin).json()["destinations"] == []
    with Session() as db:
        events = [x.event for x in db.scalars(select(m.AuditLog)) if x.event.startswith("alert_destination.")]
        assert events == ["alert_destination.added", "alert_destination.paused", "alert_destination.resumed", "alert_destination.removed"]


@pytest.mark.parametrize("kind,cfg,field", [
    ("slack", {"webhook_url": "http://hooks.slack.com/services/x"}, "webhook_url"),                 # not https
    ("slack", {"webhook_url": "https://evil.example.com/services/x"}, "webhook_url"),               # not Slack's own host
    ("slack", {"webhook_url": "https://hooks.slack.com.evil.com/x"}, "webhook_url"),                # look-alike host
    ("slack", {"webhook_url": ""}, "webhook_url"),
    ("webhook", {"url": "https://127.0.0.1/x"}, "url"),
    ("webhook", {"url": "https://10.0.0.5/x"}, "url"),
    ("webhook", {"url": "https://169.254.169.254/latest/meta-data"}, "url"),
    ("webhook", {"url": "https://[::1]/x"}, "url"),
    ("webhook", {"url": "https://localhost/x"}, "url"),
    ("webhook", {"url": "https://db.internal/x"}, "url"),
    ("webhook", {"url": "https://user:pw@example.com/x"}, "url"),
    ("webhook", {"url": "https://example.com:8443/x"}, "url"),
    ("jira", {"site_url": "https://acme.example.com", "email": "a@b.c", "api_token": "t", "project_key": "SEC"}, "site_url"),
    ("jira", {"site_url": "https://acme.atlassian.net", "email": "a@b.c", "api_token": "t"}, "project_key"),
    ("servicenow", {"instance_url": "https://acme.service-now.com", "username": "u"}, "password"),
    ("zoho_desk", {"region": "mars", "org_id": "1", "department_id": "2", "client_id": "c", "client_secret": "s", "refresh_token": "r"}, "region"),
    ("jira", {"site_url": "https://acme.atlassian.net", "email": "a@b.c", "api_token": "t", "project_key": "SEC", "extra": "x"}, "extra"),
])
def test_bad_addresses_and_fields_are_rejected_without_echoing_secrets(client, a, kind, cfg, field):
    r = add(client, a, {"kind": kind, "name": "x", "modules": ["cloud"], "config": cfg})
    assert r.status_code == 422, r.text
    assert field in r.json()["detail"]
    assert "secret-part" not in r.text and "t" != r.json()["detail"][field]


def test_all_kinds_accept_good_input(client, a):
    good = [("servicenow", {"instance_url": "https://acme.service-now.com", "username": "u", "password": "p"}),
            ("zoho_desk", {"region": "in", "org_id": "1", "department_id": "2", "client_id": "c", "client_secret": "s", "refresh_token": "r"}),
            ("teams", {"webhook_url": "https://prod-1.westus.logic.azure.com/workflows/abc"}),
            ("teams", {"webhook_url": "https://acme.webhook.office.com/webhookb2/abc"})]
    for kind, cfg in good:
        r = add(client, a, {"kind": kind, "name": kind, "modules": ["cloud"], "config": cfg})
        assert r.status_code == 201, (kind, r.text)


def test_rule_validation(client, a):
    for patch in ({"min_severity": "urgent"}, {"modules": []}, {"modules": ["nope"]}, {"name": "  "}):
        r = add(client, a, SLACK | patch)
        assert r.status_code == 422, (patch, r.text)


def test_modules_are_limited_to_what_the_plan_has(client, Session):
    e = Env(client, Session, "S", plan="starter")             # starter: leaks + compliance only
    assert add(client, e, SLACK | {"modules": ["cloud"]}).status_code == 422
    assert add(client, e, SLACK | {"modules": ["leaks"]}).status_code == 201


def test_limit_of_destinations(client, a):
    for i in range(D.MAX_DESTINATIONS):
        assert add(client, a, SLACK | {"name": f"c{i}"}).status_code == 201
    assert add(client, a, SLACK | {"name": "one more"}).status_code == 409


def test_kind_cannot_change_on_update(client, a):
    did = add(client, a).json()["id"]
    assert client.put(f"/security/alerts/destinations/{did}", json=SLACK, headers=a.admin).status_code == 422


def test_permissions(client, Session, a):
    did = add(client, a).json()["id"]
    for call in (lambda h: client.get("/security/alerts/destinations", headers=h),
                 lambda h: client.post("/security/alerts/destinations", json=JIRA, headers=h),
                 lambda h: client.put(f"/security/alerts/destinations/{did}", json=JIRA, headers=h),
                 lambda h: client.put(f"/security/alerts/destinations/{did}/enabled", json={"enabled": False}, headers=h),
                 lambda h: client.delete(f"/security/alerts/destinations/{did}", headers=h)):
        assert call(a.emp).status_code == 403            # an employee is not an admin
        assert call({}).status_code in (401, 403)         # nobody signed in
    free = Env(client, Session, "F", plan="free")
    assert client.get("/security/alerts/destinations", headers=free.admin).status_code == 403     # no Secure Watch module at all


def test_tenant_isolation(client, Session, a, b):
    did = add(client, a).json()["id"]
    assert client.get("/security/alerts/destinations", headers=b.admin).json()["destinations"] == []
    assert client.put(f"/security/alerts/destinations/{did}", json=JIRA, headers=b.admin).status_code == 404
    assert client.put(f"/security/alerts/destinations/{did}/enabled", json={"enabled": False}, headers=b.admin).status_code == 404
    assert client.delete(f"/security/alerts/destinations/{did}", headers=b.admin).status_code == 404
    with Session() as db:
        assert db.get(m.AlertDestination, did) is not None
    assert client.get("/security/alerts/destinations", headers=a.admin).json()["destinations"][0]["enabled"] is True


def test_blocked_ip_helper():
    assert all(D.blocked_ip(x) for x in ("127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.169.254", "::1", "fe80::1", "::ffff:127.0.0.1", "0.0.0.0", "224.0.0.1", "garbage"))
    assert not D.blocked_ip("8.8.8.8") and not D.blocked_ip("2606:4700:4700::1111")
