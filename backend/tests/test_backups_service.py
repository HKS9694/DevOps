from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.backups import checks as C
from app.backups import service as S
from app.backups.records import BackupRec, Inventory, ResourceRec
from app.watchdog.aws import FakeAwsConnector, FakeAwsSession, PolicyDoc
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

# The real current time, not a fixed date: the API endpoints these tests call read the real clock, so a fixed date would turn every
# backup "stale" (older than the 26-hour freshness limit) a day after it was written, and the tests would fail on their own.
NOW = datetime.now(timezone.utc).replace(microsecond=0)
ACCT = "123456789012"
RO = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": ["rds:Describe*"], "Resource": "*"}]})]


# ---- pure rules
def ev(**o):
    base = dict(name="orders", type_="rds", covered=True, age_hours=3, last_failed=False, immutable=True, cross_region=True, freshness_hours=26)
    return [c.code for c in C.evaluate(**{**base, **o})]


def test_a_fully_protected_resource_raises_nothing():
    assert ev() == []


def test_not_backed_up_is_the_only_finding_for_an_uncovered_resource():
    assert ev(covered=False, immutable=False, cross_region=False) == ["not_backed_up"]


def test_staleness_at_the_threshold_and_never_succeeded():
    assert ev(age_hours=26) == [] and ev(age_hours=26.5) == ["stale"] and ev(age_hours=None) == ["stale"]
    assert ev(age_hours=None, type_="s3") == []                      # S3 has no job age


def test_failure_immutability_and_copy():
    assert ev(last_failed=True) == ["failed"] and ev(immutable=False) == ["not_immutable"] and ev(cross_region=False) == ["no_copy"]


def test_critical_defaults_and_admin_override():
    assert C.is_critical("rds", True, False, None) and C.is_critical("dynamodb", True, False, None) and C.is_critical("efs", True, False, None)
    assert C.is_critical("ebs", True, False, None) and not C.is_critical("ebs", False, False, None)
    assert not C.is_critical("s3", True, False, None) and C.is_critical("s3", True, True, None)
    assert not C.is_critical("rds", True, False, False) and C.is_critical("s3", True, False, True)


def test_recovery_estimate_is_labelled_and_measured_time_wins():
    assert C.estimate_seconds("rds", 150, None) == 20 * 60 + 3600
    assert C.estimate_seconds("rds", 150, 900) == 900
    r = C.recovery([("a", 1000, False), ("b", 5000, False)])
    assert r == {"seconds": 5000 + 1800, "longest": "b", "all_measured": False, "basis": "estimate"}
    assert C.recovery([("a", 1000, True)])["basis"] == "measured" and C.recovery([])["seconds"] is None


# ---- sync
def res(name, type_="rds", region="us-east-1", **kw):
    return ResourceRec(type_, f"arn:{type_}:{name}", name, region, kw.pop("size_gb", 100), **kw)


def bk(name, hours_ago=3, ok=True, region="us-east-1", locked=False, type_="rds", kind="aws_backup"):
    return BackupRec(f"arn:{type_}:{name}", NOW - timedelta(hours=hours_ago), ok, region, kind, locked)


class Env:
    def __init__(self, client, Session, aws, name="A", plan="pro"):
        self.client, self.Session, self.aws = client, Session, aws
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        client.put(f"/admin/tenants/{self.tid}/plan", json={"plan": plan}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")
        self.arn = f"arn:aws:iam::{ACCT}:role/{name.lower()}"
        self.session = FakeAwsSession(RO, inventory=Inventory())
        aws.sessions[self.arn] = self.session

    def connect(self):
        self.client.put(f"/admin/tenants/{self.tid}/watchdog", json={"enabled": True}, headers=ADMIN)
        assert self.client.put("/security/aws", json={"account_id": ACCT, "role_arn": self.arn}, headers=self.admin).status_code == 200

    def sync(self, now=NOW):
        with self.Session() as db:
            out = S.sync(db, self.tid, self.aws, now=now)
            db.commit()
            return out

    def resources(self):
        with self.Session() as db:
            return {r.name: r for r in db.scalars(select(m.BackupResource).where(m.BackupResource.tenant_id == self.tid))}

    def findings(self, status=None):
        with self.Session() as db:
            q = select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == self.tid, m.SecurityFinding.module == "backups")
            return [f for f in db.scalars(q) if status is None or f.status == status]


@pytest.fixture()
def env(client, Session, monkeypatch):
    monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
    aws = FakeAwsConnector()
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: aws
    e = Env(client, Session, aws)
    e.connect()
    return e


def test_sync_creates_resources_protection_state_and_findings(env):
    env.session.inventory = Inventory(
        resources=[res("good"), res("bare"), res("old"), res("scratch", "ebs", in_use=False)],
        backups=[bk("good", locked=True, region="eu-west-1"), bk("good", locked=True), bk("old", hours_ago=60)],
        covered={"arn:rds:good", "arn:rds:old"})
    out = env.sync()
    assert out["status"] == "done" and out["new_findings"] == 4
    r = env.resources()
    assert (r["good"].covered, r["good"].immutable, r["good"].cross_region) == (True, True, True)
    assert (r["bare"].covered, r["old"].covered) == (False, True) and r["scratch"].covered is False
    titles = {f.dedupe_key.split(":")[2] for f in env.findings()}
    assert titles == {"not_backed_up", "stale", "not_immutable", "no_copy"}
    assert {f.severity for f in env.findings() if "not_backed_up" in f.dedupe_key} == {"critical"}
    assert not [f for f in env.findings() if f"backup:{r['scratch'].id}:" in f.dedupe_key]            # a disk not in use is not critical
    assert env.sync()["new_findings"] == 0                                                              # idempotent


def test_a_fixed_gap_closes_its_finding_and_a_new_gap_reopens(env):
    env.session.inventory = Inventory(resources=[res("db")])
    env.sync()
    assert [f.status for f in env.findings()] == ["open"]
    env.session.inventory = Inventory(resources=[res("db")], backups=[bk("db", locked=True), bk("db", locked=True, region="eu-west-1")], covered={"arn:rds:db"})
    env.sync()
    assert {f.status for f in env.findings()} == {"fixed"}
    env.session.inventory = Inventory(resources=[res("db")])
    env.sync()
    assert "open" in {f.status for f in env.findings()}


def test_an_unreadable_service_never_invents_gaps_or_removes_resources(env):
    env.session.inventory = Inventory(resources=[res("db")], backups=[bk("db", locked=True), bk("db", locked=True, region="eu-west-1")], covered={"arn:rds:db"})
    env.sync()
    env.session.inventory = Inventory(resources=[], errors={"rds:us-east-1": "access_denied"})
    out = env.sync()
    assert out["unreadable"] == ["rds:us-east-1"] and env.resources()["db"].status == "active" and not env.findings("open")
    env.session.inventory = Inventory(resources=[res("db")], errors={"backup:us-east-1": "access_denied"})      # backups unreadable: do not call it unprotected
    env.sync()
    assert env.resources()["db"].covered is True and not env.findings("open")
    with env.Session() as db:
        assert db.scalar(select(m.SecurityScan).where(m.SecurityScan.module == "backups").order_by(m.SecurityScan.id.desc())).reason == "partial_read"


def test_a_resource_that_disappears_is_gone_and_its_findings_close(env):
    env.session.inventory = Inventory(resources=[res("db")])
    env.sync()
    env.session.inventory = Inventory()
    env.sync()
    assert env.resources()["db"].status == "gone" and not env.findings("open")


def test_the_role_is_rechecked_and_a_writable_role_reads_nothing(env):
    env.session.inventory = Inventory(resources=[res("db")])
    env.session.allowed = {"rds:DeleteDBInstance"}
    assert env.sync()["status"] == "role_check_failed" and env.resources() == {}


def test_aws_failure_is_a_reason_code_and_keeps_previous_results(env):
    env.session.inventory = Inventory(resources=[res("db")])
    env.sync()
    env.session.fail = "throttled"
    out = env.sync()
    assert out["status"] in ("failed", "role_check_failed") and "db" in env.resources()


def test_no_connection_does_nothing(client, Session, monkeypatch):
    monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
    e = Env(client, Session, FakeAwsConnector())
    assert e.sync() == {"status": "no_connection"}


def test_readiness_counts_critical_resources_that_pass_every_check(env):
    env.session.inventory = Inventory(resources=[res("good", size_gb=150), res("bad", size_gb=10), res("pic", "s3", tagged_critical=False)],
                                      backups=[bk("good", locked=True), bk("good", locked=True, region="eu-west-1")], covered={"arn:rds:good"})
    env.sync()
    with env.Session() as db:
        r = S.readiness(db, env.tid, now=NOW)
    assert (r["critical_total"], r["critical_ok"], r["percent"]) == (2, 1, 50) and r["recovery"]["basis"] == "estimate"
    other = Env(env.client, env.Session, env.aws, "Other")
    with env.Session() as db:
        assert S.readiness(db, other.tid)["percent"] is None


def test_settings_and_override_change_the_findings_and_are_audited(env):
    env.session.inventory = Inventory(resources=[res("db")], backups=[bk("db", hours_ago=30, locked=True), bk("db", hours_ago=30, locked=True, region="eu-west-1")],
                                      covered={"arn:rds:db"})
    env.sync()
    with env.Session() as db:
        assert S.resource_checks(db.scalar(select(m.BackupResource)), 26, NOW)[0].code == "stale"
        S.update_settings(db, env.tid, "a@x.com", 48)
        rid = db.scalar(select(m.BackupResource.id))
        S.set_critical(db, env.tid, rid, False, "a@x.com")
        with pytest.raises(S.BackupError):
            S.update_settings(db, env.tid, "a@x.com", 0)
        with pytest.raises(S.BackupError):
            S.set_critical(db, env.tid + 1, rid, True, "a@x.com")
        db.commit()
        assert {a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.entity.in_(["backup_settings", "backup_resource"])))} == {"backups.settings_changed", "backups.critical_changed"}
