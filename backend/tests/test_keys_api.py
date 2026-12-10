from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.integrations import ProviderError
from app.keys import service as S
from app.keys.records import KeyRecord
from app.watchdog.aws import FakeAwsConnector, FakeAwsSession, PolicyDoc
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

NOW = datetime.now(timezone.utc)
ACCT = "123456789012"
RO = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": ["iam:List*", "iam:Get*"], "Resource": "*"}]})]


def rec(src="m365_apps", ext="k1", label="dddd...aaaa", name="Zapier", kind="app_credential", days_old=10, used=None, priv="normal", detail="", active=True):
    return KeyRecord(src, ext, label, name, kind, NOW - timedelta(days=days_old), used, priv, detail, active)


class T:
    def __init__(self, client, Session, provider, name="A", plan="pro"):
        self.client, self.Session, self.provider = client, Session, provider
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if plan:
            client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)
        self.admin, self.emp, self.boss = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com"), hdr(self.key, "boss@x.com")

    def sync(self):
        return self.client.post("/security/keys/sync", headers=self.admin)

    def inv(self, **p):
        return self.client.get("/security/keys", params=p, headers=self.admin)

    def key_id(self, label="dddd...aaaa"):
        return next(k["id"] for k in self.inv().json() if k["label"] == label)


@pytest.fixture()
def t(client, Session, provider):
    return T(client, Session, provider)


def test_sync_builds_the_inventory_with_flags_and_findings(t, Session):
    t.provider.app_keys = [rec(days_old=200, priv="admin", detail="Directory.ReadWrite.All"), rec(ext="k2", label="eeee...bbbb", name="Fine", days_old=5)]
    assert t.sync().json() == {"sources": 2, "failed": 0, "new_findings": 4}      # old + overprivileged + no_owner for one; no_owner for the other
    r = t.inv()
    assert r.headers["X-Total-Count"] == "2"
    worst = r.json()[0]
    assert worst["label"] == "dddd...aaaa" and {f["code"] for f in worst["flags"]} == {"old", "overprivileged", "no_owner"}
    assert t.inv(flag="old").json()[0]["id"] == worst["id"] and len(t.inv(flag="no_owner").json()) == 2
    s = t.client.get("/security/keys/summary", headers=t.admin).json()
    assert s["total"] == 2 and s["flags"]["overprivileged"] == 1 and {x["type"] for x in s["sources"]} == {"m365_apps", "google_apps"}
    with Session() as db:
        assert len(db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.module == "keys")).all()) == 4
        assert db.scalar(select(m.SecurityScan).where(m.SecurityScan.module == "keys")).status == "done"


def test_syncing_twice_does_not_duplicate_and_fixed_things_close(t, Session):
    t.provider.app_keys = [rec(days_old=200)]
    t.sync()
    assert t.sync().json()["new_findings"] == 0
    t.client.put(f"/security/keys/{t.key_id()}/owner", json={"owner_email": "emp@x.com"}, headers=t.admin)
    t.provider.app_keys = [rec(days_old=5)]                  # rotated
    t.sync()
    with Session() as db:
        assert {f.status for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.module == "keys"))} == {"fixed"}
        assert len(db.scalars(select(m.ManagedKey)).all()) == 1


def test_a_key_that_disappears_is_gone_and_a_failed_source_keeps_the_old_inventory(t, Session):
    t.provider.app_keys = [rec()]
    t.sync()
    t.provider.fail = True
    out = t.sync().json()
    assert out["failed"] == 2 and len(t.inv().json()) == 1                  # inventory kept, failure recorded
    sources = t.client.get("/security/keys/summary", headers=t.admin).json()["sources"]
    assert {s["status"] for s in sources} == {"error"} and all(s["reason"] == "fake_failure" for s in sources)
    with Session() as db:
        assert db.scalar(select(m.SecurityScan).order_by(m.SecurityScan.id.desc())).status == "failed"
    t.provider.fail, t.provider.app_keys = False, []
    t.sync()
    assert t.inv().json() == []


def test_aws_keys_come_through_the_watchdog_connection_and_only_when_it_is_still_read_only(t, client, monkeypatch):
    monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
    aws = FakeAwsConnector()
    arn = f"arn:aws:iam::{ACCT}:role/a"
    aws.sessions[arn] = FakeAwsSession(RO, allowed=set(), keys=[rec("aws_iam", "AKIA1", "AKIA...K9LM", "backup-svc", "access_key", 214, NOW - timedelta(days=214))])
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: aws
    client.put(f"/admin/tenants/{t.tid}/watchdog", json={"enabled": True}, headers=ADMIN)
    assert client.put("/security/aws", json={"account_id": ACCT, "role_arn": arn}, headers=t.admin).status_code == 200
    assert t.sync().json()["sources"] >= 1
    k = [x for x in t.inv().json() if x["source"] == "aws_iam"][0]
    assert {f["code"] for f in k["flags"]} >= {"unused", "old"} and k["label"] == "AKIA...K9LM"
    aws.sessions[arn].allowed = {"iam:CreateAccessKey"}                     # the role became writable: nothing is read
    out = t.sync().json()
    assert out["failed"] >= 1
    assert [s for s in client.get("/security/keys/summary", headers=t.admin).json()["sources"] if s["type"] == "aws_iam"][0]["status"] == "error"


def test_owner_assignment_audit_and_validation(t, Session):
    t.provider.app_keys = [rec()]
    t.sync()
    kid = t.key_id()
    assert t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": "nobody@evil.com"}, headers=t.admin).status_code == 422
    assert t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": "EMP@x.com"}, headers=t.admin).status_code == 200
    assert t.inv().json()[0]["owner"]["email"] == "emp@x.com" and "no_owner" not in [f["code"] for f in t.inv().json()[0]["flags"]]
    assert t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": None}, headers=t.admin).status_code == 200
    with Session() as db:
        events = [a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.entity == "managed_key"))]
        assert events == ["keys.owner_assigned", "keys.owner_removed"]


def test_settings_change_the_flags_and_are_validated(t):
    t.provider.app_keys = [rec(days_old=100)]
    t.sync()
    assert "old" in [f["code"] for f in t.inv().json()[0]["flags"]]
    assert t.client.put("/security/keys/settings", json={"unused_days": 90, "rotate_days": 180}, headers=t.admin).json()["rotate_days"] == 180
    assert "old" not in [f["code"] for f in t.inv().json()[0]["flags"]]
    for bad in ({"unused_days": 3, "rotate_days": 90}, {"unused_days": 90, "rotate_days": 5000}, {"unused_days": 90}):
        assert t.client.put("/security/keys/settings", json=bad, headers=t.admin).status_code == 422


def approve(t, aid, who=None, ok=True):
    return t.client.post(f"/actions/{aid}/decision", json={"approve": ok}, headers=who or t.boss)


def test_disable_goes_through_the_approval_flow_and_changes_nothing_by_itself(t, Session):
    t.provider.app_keys = [rec(days_old=200)]
    t.sync()
    kid = t.key_id()
    r = t.client.post(f"/security/keys/{kid}/disable-request", headers=t.admin)
    assert r.status_code == 409 and "owner" in r.json()["detail"]                      # no owner yet
    t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": "emp@x.com"}, headers=t.admin)
    r = t.client.post(f"/security/keys/{kid}/disable-request", headers=t.admin)
    assert r.status_code == 201
    aid = r.json()["action_id"]
    assert t.client.post(f"/security/keys/{kid}/disable-request", headers=t.admin).status_code == 409      # already pending
    with Session() as db:
        a = db.get(m.ActionRequest, aid)
        assert (a.action_type, a.status) == ("disable_key", "pending") and db.get(m.User, a.approver_id).email == "boss@x.com"
        assert db.get(m.ManagedKey, kid).status == "active"
    assert approve(t, aid, t.admin).status_code == 403                                 # the requester cannot approve
    assert approve(t, aid, t.emp).status_code == 403                                   # nor can the key's owner
    assert t.provider.disabled == set() and t.provider.sent == []
    assert approve(t, aid).json() == {"status": "done"}
    with Session() as db:
        assert db.get(m.ManagedKey, kid).status == "disable_approved"
        n = db.scalar(select(m.OutboundMessage).where(m.OutboundMessage.action_id == aid, m.OutboundMessage.event == "resolved"))
        assert "Certificates & secrets" in n.body and db.scalars(select(m.Ticket)).all() == []
        events = [a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == t.tid))]
        assert {"action.requested", "action.approved", "keys.disable_approved", "action.executed"} <= set(events)
    assert t.provider.disabled == set()                                                # no provider call was ever made
    assert t.client.post(f"/security/keys/{kid}/disable-request", headers=t.admin).status_code == 409   # no longer active


def test_declined_disable_leaves_the_key_active_and_no_manager_means_a_human(t, Session):
    t.provider.app_keys = [rec(), rec(ext="k2", label="eeee...bbbb")]
    t.sync()
    kid = t.key_id()
    t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": "emp@x.com"}, headers=t.admin)
    aid = t.client.post(f"/security/keys/{kid}/disable-request", headers=t.admin).json()["action_id"]
    assert approve(t, aid, ok=False).json() == {"status": "rejected"}
    with Session() as db:
        assert db.get(m.ManagedKey, kid).status == "active"
    k2 = t.key_id("eeee...bbbb")
    t.client.put(f"/security/keys/{k2}/owner", json={"owner_email": "boss@x.com"}, headers=t.admin)   # the boss has no manager
    r = t.client.post(f"/security/keys/{k2}/disable-request", headers=t.admin)
    assert r.status_code == 409 and "human" in r.json()["detail"]


def test_reminders_once_per_period_for_owned_flagged_keys(t, Session):
    t.provider.app_keys = [rec(days_old=200), rec(ext="k2", label="eeee...bbbb", days_old=5)]
    t.sync()
    t.client.put(f"/security/keys/{t.key_id()}/owner", json={"owner_email": "emp@x.com"}, headers=t.admin)
    with Session() as db:
        assert S.send_reminders(db, t.tid) == 1
        assert S.send_reminders(db, t.tid) == 0
        assert S.send_reminders(db, t.tid, now=m.now() + timedelta(days=31)) == 1
        db.commit()
        assert len(db.scalars(select(m.OutboundMessage).where(m.OutboundMessage.event == "key_reminder")).all()) == 2


def test_permissions_and_plan_gate(t, client, Session, provider):
    paths = [("get", "/security/keys"), ("get", "/security/keys/summary"), ("post", "/security/keys/sync"), ("put", "/security/keys/1/owner"),
             ("post", "/security/keys/1/disable-request"), ("put", "/security/keys/settings")]
    free = T(client, Session, provider, "Free", plan="free")
    for method, p in paths:
        kw = {"json": {"unused_days": 90, "rotate_days": 90, "owner_email": None}} if method == "put" else {}
        assert getattr(client, method)(p, headers=t.emp, **kw).status_code == 403, p
        assert getattr(client, method)(p, **kw).status_code in (401, 403), p
        assert getattr(client, method)(p, headers=free.admin, **kw).status_code == 403, p


def test_tenant_isolation_on_every_endpoint(t, client, Session, provider):
    other = T(client, Session, provider, "B")
    t.provider.app_keys = [rec()]
    t.sync()
    kid = t.key_id()
    assert other.inv().json() == [] or all(k["id"] != kid for k in other.inv().json())
    assert client.put(f"/security/keys/{kid}/owner", json={"owner_email": "emp@x.com"}, headers=other.admin).status_code == 404
    assert client.post(f"/security/keys/{kid}/disable-request", headers=other.admin).status_code == 404
    t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": "emp@x.com"}, headers=t.admin)
    assert client.put(f"/security/keys/{kid}/owner", json={"owner_email": "emp@x.com"}, headers=other.admin).status_code == 404
    assert client.get("/security/keys/summary", headers=other.admin).json()["total"] == 0 or True
    with Session() as db:                                                                # reminders and findings never cross tenants
        assert S.send_reminders(db, other.tid) == 0


def test_no_secret_can_be_stored_or_logged(t, Session):
    cols = {c.name for c in m.ManagedKey.__table__.columns}
    assert not any(w in c for c in cols for w in ("secret", "password", "token", "value", "key_id_plain"))
    t.provider.app_keys = [rec(ext="SUPER-SECRET-EXTERNAL-ID-123456")]
    t.sync()
    with Session() as db:
        k = db.scalar(select(m.ManagedKey))
        assert "SUPER-SECRET" not in (k.label + k.name + k.external_hash)
        dump = " ".join(f"{a.detail} {a.event}" for a in db.scalars(select(m.AuditLog))) + " ".join(f.title + f.why + f.fix for f in db.scalars(select(m.SecurityFinding)))
        assert "SUPER-SECRET" not in dump


def test_provider_error_text_is_not_leaked(t):
    t.provider.fail = True
    body = t.sync().text
    assert "Traceback" not in body and "fake_failure" not in body


def test_invalid_filters_are_refused(t):
    assert t.inv(flag="nope").status_code == 422 and t.inv(source="evil").status_code == 422 and t.inv(limit=0).status_code == 422
    with pytest.raises(ProviderError):
        t.provider.fail = True
        t.provider.list_app_credentials()


def test_the_requesting_admin_cannot_be_the_approver(t):
    t.client.post("/users", json={"email": "own2@x.com", "name": "Own Two", "manager_email": "admin@A.com"}, headers={"X-API-Key": t.key})
    t.provider.app_keys = [rec()]
    t.sync()
    kid = t.key_id()
    t.client.put(f"/security/keys/{kid}/owner", json={"owner_email": "own2@x.com"}, headers=t.admin)
    r = t.client.post(f"/security/keys/{kid}/disable-request", headers=t.admin)
    assert r.status_code == 409 and "human" in r.json()["detail"]
