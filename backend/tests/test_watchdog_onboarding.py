"""Connecting an AWS account in three clicks: a stable ExternalId, a derived role ARN, the launch link, and defaults on the first success."""
from urllib.parse import parse_qs, urlparse

import pytest
from sqlalchemy import select

from app import crypto, deps, main
from app import models as m
from app.watchdog.aws import FakeAwsSession, PolicyDoc
from tests import test_watchdog_api as base

rig = base.rig
ACCT, OK = base.ACCT, base.OK
TEMPLATE = "https://esyshapes-public.s3.amazonaws.com/aws-readonly-role.yaml"


def derived(name="EsySecureWatch-ReadOnly"):
    return f"arn:aws:iam::{ACCT}:role/{name}"


def put(e, **body):
    return e.client.put("/security/aws", json={"account_id": ACCT, **body}, headers=e.admin)


def ext_id(e):
    return e.client.get("/security/aws", headers=e.admin).json()["external_id"]


def schedules(rig, tid):
    with rig.Session() as db:
        return db.scalars(select(m.ScanSchedule).where(m.ScanSchedule.tenant_id == tid).order_by(m.ScanSchedule.kind)).all()


def audits(rig, tid):
    with rig.Session() as db:
        return [a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == tid).order_by(m.AuditLog.id))]


# ---- the account id is enough: the role ARN is derived
def test_only_the_account_id_is_needed_and_the_role_arn_is_derived(rig):
    e = rig.env()
    r = put(e)
    assert r.status_code == 200 and r.json()["role_arn"] == derived() and r.json()["role_name"] == "EsySecureWatch-ReadOnly"


def test_the_role_name_can_be_set_by_the_operator_and_a_bad_one_falls_back(rig, monkeypatch):
    e = rig.env()
    monkeypatch.setenv("WATCHDOG_ROLE_NAME", "Acme-Watch")
    assert put(e).json()["role_arn"] == derived("Acme-Watch")
    e2 = rig.env("B")
    monkeypatch.setenv("WATCHDOG_ROLE_NAME", "bad name/with slash")
    assert put(e2).json()["role_arn"] == derived()


def test_a_role_arn_given_by_hand_is_kept_and_still_validated(rig):
    e = rig.env()
    custom = f"arn:aws:iam::{ACCT}:role/it-helpdesk-cloud-watchdog"
    assert put(e, role_arn=custom).json()["role_arn"] == custom
    assert put(e, regions=["us-east-1"]).json()["role_arn"] == custom          # saving regions again does not replace it
    assert put(e, role_arn="arn:aws:iam::999999999999:role/x").status_code == 422     # another account's role
    assert put(e, role_arn="arn:aws:iam::123456789012:user/bob").status_code == 422   # not a role
    assert e.client.put("/security/aws", json={"account_id": "12345"}, headers=e.admin).status_code == 422


# ---- the ExternalId stays the same for a company
def test_the_external_id_survives_disconnect_and_reconnect(rig):
    e = rig.env()
    put(e)
    first = ext_id(e)
    assert rig.client.delete("/security/aws", headers=e.admin).status_code == 200
    put(e)
    assert ext_id(e) == first
    assert audits(rig, e.tid).count("aws.external_id_created") == 1


def test_a_company_that_connected_before_keeps_its_existing_external_id(rig):
    e = rig.env()
    put(e)
    first = ext_id(e)
    with rig.Session() as db:                        # as if the connection pre-dates the company-level id
        db.get(m.Tenant, e.tid).aws_external_id_enc = None
        db.commit()
    put(e, regions=["us-east-1"])
    assert ext_id(e) == first
    with rig.Session() as db:
        assert crypto.decrypt(db.get(m.Tenant, e.tid).aws_external_id_enc) == first


def test_each_company_has_its_own_external_id(rig):
    a, b = rig.env("A"), rig.env("B")
    put(a)
    put(b)
    assert ext_id(a) != ext_id(b)


# ---- the launch link
def test_launch_link_has_everything_filled_in_and_only_the_owner_company_sees_it(rig, monkeypatch):
    monkeypatch.setenv("WATCHDOG_TEMPLATE_URL", TEMPLATE)
    a, b = rig.env("A"), rig.env("B")
    put(a)
    put(b)
    url = rig.client.get("/security/aws", headers=a.admin).json()["launch_url"]
    parts = urlparse(url)
    assert parts.netloc == "console.aws.amazon.com" and parts.path.endswith("/cloudformation/home")
    q = parse_qs(parts.fragment.split("?", 1)[1])
    assert q["templateURL"] == [TEMPLATE] and q["param_TrustedAccountId"] == ["999999999999"]
    assert q["param_ExternalId"] == [ext_id(a)] and q["param_RoleName"] == ["EsySecureWatch-ReadOnly"]
    other = rig.client.get("/security/aws", headers=b.admin).json()["launch_url"]
    assert ext_id(a) not in other and ext_id(b) in other           # isolation: B never gets A's id
    assert rig.client.get("/security/aws", headers=a.emp).status_code == 403   # an employee gets nothing


@pytest.mark.parametrize("template", ["", "http://insecure.example/t.yaml", "ftp://x/t.yaml"])
def test_no_launch_link_without_an_https_template_url(rig, monkeypatch, template):
    monkeypatch.setenv("WATCHDOG_TEMPLATE_URL", template)
    e = rig.env()
    put(e)
    assert rig.client.get("/security/aws", headers=e.admin).json()["launch_url"] is None


def test_without_an_aws_identity_the_page_is_told_it_is_not_available(rig, monkeypatch):
    monkeypatch.delenv("WATCHDOG_AWS_ACCOUNT_ID")
    e = rig.env()
    j = rig.client.get("/security/aws", headers=e.admin).json()
    assert j["available"] is False and j.get("launch_url") is None
    put(e)
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: None                    # what the real dependency returns here
    assert rig.client.post("/security/aws/verify", headers=e.admin).status_code == 503


# ---- defaults on the first success
def connect_and_verify(rig, e, arn=None):
    put(e)
    rig.aws.sessions[arn or derived()] = FakeAwsSession(OK)
    rig.aws.external_ids[arn or derived()] = ext_id(e)
    return rig.client.post("/security/aws/verify", headers=e.admin)


def test_first_success_switches_on_the_standard_schedules_and_queues_a_first_scan(rig):
    e = rig.env()
    r = connect_and_verify(rig, e)
    assert r.json()["ok"] is True and r.json()["status"] == "connected"
    rows = schedules(rig, e.tid)
    assert [(s.kind, s.frequency, s.times, s.weekdays, s.enabled) for s in rows] == [
        ("cost", "weekly", "03:00", "0", True), ("security", "daily", "03:00", "", True)]
    assert all(s.next_run_at is not None for s in rows)
    assert rig.queue.jobs == [("run_watchdog_scan", e.tid)]
    ev = audits(rig, e.tid)
    assert "aws.defaults_applied" in ev and "watchdog.scan_requested" in ev


def test_defaults_are_applied_only_once_and_never_over_the_companys_own_schedules(rig):
    e = rig.env()
    connect_and_verify(rig, e)
    rig.client.post("/security/cloud/schedules/security/pause", headers=e.admin)
    rig.queue.jobs.clear()
    rig.client.post("/security/aws/verify", headers=e.admin)
    assert [s.enabled for s in schedules(rig, e.tid) if s.kind == "security"] == [False]      # a pause is respected
    assert rig.queue.jobs == []
    assert audits(rig, e.tid).count("aws.defaults_applied") == 1


def test_a_company_with_its_own_schedule_keeps_it(rig):
    e = rig.env()
    rig.client.put("/security/cloud/schedules/security", json={"frequency": "weekly", "times": ["06:30"], "weekdays": [2]}, headers=e.admin)
    connect_and_verify(rig, e)
    rows = schedules(rig, e.tid)
    assert [(s.kind, s.frequency, s.times) for s in rows] == [("security", "weekly", "06:30")]
    assert rig.queue.jobs == []


@pytest.mark.parametrize("fail", ["cannot_assume", "access_denied", "unavailable"])
def test_nothing_is_switched_on_when_the_role_cannot_be_used(rig, fail):
    e = rig.env()
    put(e)
    rig.aws.fail = fail
    r = rig.client.post("/security/aws/verify", headers=e.admin)
    assert r.json()["ok"] is False and schedules(rig, e.tid) == [] and rig.queue.jobs == []


def test_a_role_that_allows_too_much_gets_no_defaults(rig):
    e = rig.env()
    put(e)
    rig.aws.sessions[derived()] = FakeAwsSession([PolicyDoc("rw", {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})])
    r = rig.client.post("/security/aws/verify", headers=e.admin)
    assert r.json()["status"] == "rejected" and schedules(rig, e.tid) == []


def test_a_failing_queue_never_fails_the_check(rig, monkeypatch):
    e = rig.env()
    monkeypatch.setattr(rig.queue, "enqueue", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("redis down")))
    r = connect_and_verify(rig, e)
    assert r.status_code == 200 and r.json()["ok"] is True and len(schedules(rig, e.tid)) == 2


def test_reasons_and_audit_never_contain_the_external_id(rig):
    e = rig.env()
    connect_and_verify(rig, e)
    x = ext_id(e)
    with rig.Session() as db:
        assert all(x not in (a.detail or "") for a in db.scalars(select(m.AuditLog)))
        assert x not in (db.get(m.Tenant, e.tid).aws_external_id_enc or "")                    # stored encrypted, not as text


def test_permissions_and_module_switch(rig):
    e = rig.env("A", enable=False)
    assert put(e).status_code == 403                                              # Cloud Watchdog is not switched on
    e = rig.env("B")
    assert rig.client.put("/security/aws", json={"account_id": ACCT}, headers=e.emp).status_code == 403
    assert rig.client.post("/security/aws/verify", headers=e.emp).status_code == 403
