from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app import deps, main
from app import models as m
from app.backups import restore as R
from app.backups.records import BackupRec, Inventory
from app.backups.sandbox import FakeSandboxConnector, FakeSandboxSession
from app.watchdog.aws import AwsError, BotoSession, FakeAwsConnector, PolicyDoc
from tests.conftest import ADMIN
from tests.test_backups_service import ACCT, Env, res

# The real current time, not a fixed date: the API endpoints these tests call read the real clock, so a fixed date would turn every
# backup "stale" (older than the 26-hour freshness limit) a day after it was written, and the tests would fail on their own.
NOW = datetime.now(timezone.utc).replace(microsecond=0)
SBX = "999988887777"
SBX_ARN = f"arn:aws:iam::{SBX}:role/restore-sandbox"
GOOD = [PolicyDoc("sandbox", {"Statement": [
    {"Effect": "Allow", "Action": ["rds:Describe*", "ec2:Describe*"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["rds:RestoreDBInstanceFromDBSnapshot", "rds:DeleteDBInstance", "rds:AddTagsToResource"], "Resource": "*",
     "Condition": {"StringEquals": {"aws:ResourceTag/it-helpdesk-restore-test": "*"}}}]})]


def snap(name="orders", hours_ago=3):
    return BackupRec(f"arn:rds:{name}", NOW - timedelta(hours=hours_ago), True, "us-east-1", "native_snapshot", False, f"arn:aws:rds:us-east-1:{ACCT}:snapshot:{name}-1")


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class Rig:
    def __init__(self, client, Session, monkeypatch):
        monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
        self.aws, self.sbx = FakeAwsConnector(), FakeSandboxConnector()
        self.session = FakeSandboxSession(GOOD)
        self.sbx.sessions[SBX_ARN] = self.session
        self.clock = Clock()
        self.client, self.Session = client, Session
        self.ran: list[int] = []
        rig = self

        class Q:
            def enqueue(self, func, test_id):
                rig.ran.append(test_id)
                with Session() as db:
                    R.run_restore(db, test_id, rig.sbx, sleep=rig.clock.sleep, clock=rig.clock)

        main.app.dependency_overrides[deps.get_aws_connector] = lambda: self.aws
        main.app.dependency_overrides[deps.get_sandbox_connector] = lambda: self.sbx
        monkeypatch.setattr(deps, "get_queue", lambda: Q())
        self.env = Env(client, Session, self.aws)
        self.env.connect()
        self.env.session.inventory = Inventory(resources=[res("orders", size_gb=100)], backups=[snap()], covered={"arn:rds:orders"})
        self.env.sync()
        with Session() as db:                                         # a second administrator, the approver
            db.execute(update(m.User).where(m.User.email == "boss@x.com").values(is_admin=True))
            db.commit()
        self.boss = {"X-API-Key": self.env.key, "X-User-Email": "boss@x.com"}
        self.rid = self.env.client.get("/security/backups", headers=self.env.admin).json()[0]["id"]

    def connect(self, account=SBX, arn=SBX_ARN, region="ap-south-1"):
        return self.client.put("/security/backups/sandbox", json={"account_id": account, "role_arn": arn, "region": region}, headers=self.env.admin)

    def verify(self):
        return self.client.post("/security/backups/sandbox/verify", headers=self.env.admin)

    def ready(self):
        assert self.connect().status_code == 200 and self.verify().json()["ok"] is True

    def request(self):
        return self.client.post(f"/security/backups/{self.rid}/restore-test", headers=self.env.admin)

    def approve(self, ok=True, who=None):
        aid = self.client.get("/security/backups/restore-tests", headers=self.env.admin)
        return aid

    def decide(self, action_id, ok=True, who=None):
        return self.client.post(f"/actions/{action_id}/decision", json={"approve": ok}, headers=who or self.boss)

    def tests(self):
        with self.Session() as db:
            return db.scalars(select(m.RestoreTest)).all()


@pytest.fixture()
def rig(client, Session, monkeypatch):
    return Rig(client, Session, monkeypatch)


# ---- the sandbox role check
def viol(*stmts):
    return R.sandbox_violations([PolicyDoc("p", {"Statement": list(stmts)})])


def test_sandbox_policy_rules():
    assert R.sandbox_violations(GOOD) == []
    assert viol({"Effect": "Allow", "Action": "*", "Resource": "*"}) == ["too_broad:*"]
    assert viol({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}) == ["too_broad:s3:*"]
    assert viol({"Effect": "Allow", "Action": "rds:DeleteDBInstance", "Resource": "*"}) == ["needs_tag_condition:rds:DeleteDBInstance"]
    assert viol({"Effect": "Allow", "Action": "ec2:TerminateInstances", "Resource": "*", "Condition": {"StringEquals": {"aws:ResourceTag/x": "y"}}}) == ["not_allowed:ec2:TerminateInstances"]
    assert viol({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}) == ["data_read:s3:GetObject"]
    assert viol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}) == ["not_action"]
    assert viol({"Effect": "Deny", "Action": "*", "Resource": "*"}) == []
    assert R.sandbox_violations([PolicyDoc("p", {"Statement": "nonsense"})]) == ["unreadable_policy"]


# ---- connecting the sandbox
def test_sandbox_connection_rules(rig):
    assert rig.connect(account=ACCT, arn=f"arn:aws:iam::{ACCT}:role/x").status_code == 409                   # same account as production
    assert rig.connect(arn="arn:aws:iam::111122223333:role/x").status_code == 422                            # account mismatch
    assert rig.connect(region="Mars!").status_code == 422
    r = rig.connect()
    assert r.status_code == 200 and r.json()["external_id"] and not r.json()["connected"]
    assert rig.verify().json()["ok"] is True and rig.client.get("/security/backups/sandbox", headers=rig.env.admin).json()["connected"] is True
    assert rig.verify().status_code == 429
    assert rig.client.delete("/security/backups/sandbox", headers=rig.env.admin).status_code == 200
    assert rig.client.delete("/security/backups/sandbox", headers=rig.env.admin).status_code == 404


def test_a_broad_sandbox_role_is_rejected_and_an_unassumable_one_is_an_error(rig):
    rig.session.policies = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": "rds:*", "Resource": "*"}, {"Effect": "Allow", "Action": "iam:CreateUser", "Resource": "*"}]})]
    rig.connect()
    out = rig.verify().json()
    assert out["ok"] is False and out["status"] == "rejected" and any(x.startswith("not_allowed:iam:CreateUser") for x in out["reasons"])
    assert rig.request().status_code == 409                                                                     # not connected
    rig.sbx.fail = "cannot_assume"
    with rig.Session() as db:
        db.execute(update(m.SandboxConnection).values(last_checked_at=None))
        db.commit()
    assert rig.verify().json()["status"] == "error"


# ---- asking
def test_request_preconditions(rig):
    assert rig.request().status_code == 409 and "sandbox" in rig.request().json()["detail"]
    rig.ready()
    with rig.Session() as db:
        db.execute(update(m.BackupResource).values(size_gb=900))
        db.commit()
    assert rig.request().status_code == 409 and "limit" in rig.request().json()["detail"]
    with rig.Session() as db:
        db.execute(update(m.BackupResource).values(size_gb=100, latest_ref=None))
        db.commit()
    assert rig.request().status_code == 409 and "snapshot" in rig.request().json()["detail"]
    with rig.Session() as db:
        db.execute(update(m.BackupResource).values(latest_ref="arn:snap", type="dynamodb"))
        db.commit()
    assert rig.request().status_code == 409 and "RDS" in rig.request().json()["detail"]
    assert rig.client.post("/security/backups/99999/restore-test", headers=rig.env.admin).status_code == 404
    assert rig.session.log == []                                                                                # nothing was ever created


def test_a_second_administrator_is_needed_and_the_requester_cannot_approve(rig):
    rig.ready()
    with rig.Session() as db:
        db.execute(update(m.User).where(m.User.email == "boss@x.com").values(is_admin=False))
        db.commit()
    r = rig.request()
    assert r.status_code == 409 and "second administrator" in r.json()["detail"]
    with rig.Session() as db:
        db.execute(update(m.User).where(m.User.email == "boss@x.com").values(is_admin=True))
        db.commit()
    r = rig.request()
    assert r.status_code == 201
    aid = r.json()["action_id"]
    assert rig.decide(aid, who=rig.env.admin).status_code == 403                                               # self-approval
    assert rig.decide(aid, who=rig.env.emp).status_code == 403
    assert rig.session.log == [] and rig.ran == [] and rig.tests()[0].status == "requested"
    assert rig.request().status_code == 409                                                                     # already in progress


def test_nothing_runs_until_the_named_approver_says_yes_and_a_no_runs_nothing(rig):
    rig.ready()
    aid = rig.request().json()["action_id"]
    assert rig.decide(aid, ok=False).json() == {"status": "rejected"}
    assert rig.session.log == [] and rig.ran == []
    with rig.Session() as db:
        t = db.scalar(select(m.RestoreTest))
        assert R.run_restore(db, t.id, rig.sbx)["skipped"] == "not approved"                                    # a direct call cannot bypass it either
    assert rig.session.log == []


# ---- running
def run_ok(rig):
    rig.ready()
    aid = rig.request().json()["action_id"]
    assert rig.decide(aid).json() == {"status": "done"}
    return aid


def test_approved_test_restores_measures_cleans_up_and_tells_the_requester(rig):
    rig.session.statuses = ["creating", "creating", "available"]
    run_ok(rig)
    t = rig.tests()[0]
    assert (t.status, t.cleanup, t.reason) == ("succeeded", "done", None) and t.measured_seconds == 60
    ops = [x[0] for x in rig.session.log]
    assert ops[0] == "restore" and "delete" in ops and rig.session.instances == {}
    restore = rig.session.log[0]
    assert restore[1].endswith("snapshot:orders-1") and restore[3] == "ap-south-1" and restore[2].startswith("ithd-rt-")
    with rig.Session() as db:
        r = db.scalar(select(m.BackupResource))
        assert r.measured_restore_seconds == 60
        n = db.scalar(select(m.Notification).where(m.Notification.event == "restore_result"))
        assert "worked" in n.detail and "deleted again" in n.detail
        assert db.get(m.Ticket, db.scalar(select(m.ActionRequest)).ticket_id).status == "resolved"
        events = {a.event for a in db.scalars(select(m.AuditLog))}
        assert {"action.requested", "action.approved", "restore.approved", "restore.started", "restore.cleanup_verified", "restore.succeeded"} <= events
        assert not db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.dedupe_key.like("backup:restore:%"))).all()
    assert rig.aws.calls and all("restore-sandbox" not in a for a, _ in rig.aws.calls)                          # the production connector never saw the sandbox role
    assert all(acct == SBX for acct, _ in rig.sbx.calls)
    est = rig.client.get("/security/backups/summary", headers=rig.env.admin).json()["readiness"]["recovery"]
    assert est["seconds"] == 60 + 1800


def test_the_measured_time_replaces_the_estimate_and_the_job_is_not_repeatable(rig):
    run_ok(rig)
    with rig.Session() as db:
        tid = db.scalar(select(m.RestoreTest.id))
        assert R.run_restore(db, tid, rig.sbx)["skipped"] == "not approved"                                     # already succeeded
    assert len([x for x in rig.session.log if x[0] == "restore"]) == 1


@pytest.mark.parametrize("statuses,error,reason", [(["creating"], None, "timeout"), (["failed"], None, "restore_failed"), (["available"], "snapshot_not_accessible", "snapshot_not_accessible")])
def test_failures_are_reason_codes_and_always_clean_up(rig, statuses, error, reason):
    rig.session.statuses, rig.session.restore_error = statuses, error
    run_ok(rig)
    t = rig.tests()[0]
    assert (t.status, t.reason, t.cleanup) == ("failed", reason, "done") and rig.session.instances == {}
    with rig.Session() as db:
        n = db.scalar(select(m.Notification).where(m.Notification.event == "restore_result"))
        assert "did not complete" in n.detail and "production account" in n.detail
        assert db.get(m.Ticket, db.scalar(select(m.ActionRequest)).ticket_id).status == "escalated"
        assert db.scalar(select(m.BackupResource)).measured_restore_seconds is None


def test_a_leftover_is_detected_and_raised_as_a_critical_finding(rig):
    rig.session.keeps_instances = True
    run_ok(rig)
    t = rig.tests()[0]
    assert t.status == "succeeded" and t.cleanup == "failed"
    with rig.Session() as db:
        f = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.dedupe_key == f"backup:restore:{t.id}"))
        assert f.severity == "critical" and "left a database behind" in f.title and "ithd-rt-" in f.fix
        assert "restore.cleanup_failed" in {a.event for a in db.scalars(select(m.AuditLog))}
        R_findings = S_raise(db, rig)
        assert R_findings.status in ("open", "acknowledged")                                                    # a normal sync does not close it


def S_raise(db, rig):                                                                                            # noqa: N802
    from app.backups import service as S
    S.raise_findings(db, rig.env.tid, NOW)
    return db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.dedupe_key.like("backup:restore:%")))


def test_preconditions_are_rechecked_when_it_runs(rig):
    run_ok(rig)
    # an approved-looking test with no approved action behind it, then one whose sandbox was disconnected before the job ran
    with rig.Session() as db:
        t = m.RestoreTest(tenant_id=rig.env.tid, resource_id=rig.rid, requested_by="x", status="approved", action_id=None)
        db.add(t)
        db.commit()
        assert R.run_restore(db, t.id, rig.sbx)["skipped"] == "preconditions"                                    # no approved action behind it
    rig.client.delete("/security/backups/sandbox", headers=rig.env.admin)
    with rig.Session() as db:
        a = db.scalar(select(m.ActionRequest))
        t = m.RestoreTest(tenant_id=rig.env.tid, resource_id=rig.rid, requested_by="x", status="approved", action_id=a.id)
        db.add(t)
        db.commit()
        assert R.run_restore(db, t.id, rig.sbx)["skipped"] == "preconditions"                                    # no sandbox any more


def test_a_sandbox_role_that_became_too_broad_blocks_the_run(rig):
    rig.ready()
    aid = rig.request().json()["action_id"]
    rig.session.policies = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"}]})]
    rig.decide(aid)
    t = rig.tests()[0]
    assert (t.status, t.reason) == ("failed", "sandbox_not_ready") and not [x for x in rig.session.log if x[0] == "restore"]


def test_process_pending_only_picks_up_old_approved_tests(rig):
    rig.ready()
    aid = rig.request().json()["action_id"]
    rig.decide(aid, who=rig.boss)
    assert rig.tests()[0].status == "succeeded"
    with rig.Session() as db:
        t = m.RestoreTest(tenant_id=rig.env.tid, resource_id=rig.rid, requested_by="x", status="approved", action_id=aid, created_at=m.now() - timedelta(hours=1))
        fresh = m.RestoreTest(tenant_id=rig.env.tid, resource_id=rig.rid, requested_by="x", status="approved", action_id=aid)
        db.add_all([t, fresh])
        db.commit()
        done = R.process_pending(db, rig.sbx)
        assert len(done) == 1 and db.get(m.RestoreTest, fresh.id).status == "approved"


# ---- the real session only deletes what it named
def test_boto_sandbox_refuses_to_delete_anything_it_did_not_name():
    from app.backups.sandbox import BotoSandboxSession
    s = BotoSandboxSession("arn:aws:iam::1:role/x", None, make_client=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no AWS call expected")))
    for bad in ("production-db", "ithd-rt-1", "ithd-rt-1-ZZZZZZ", "ithd-rt-1-abc123; drop", ""):
        with pytest.raises(AwsError):
            s.delete_rds(bad, "us-east-1")
    assert isinstance(s, BotoSession)


# ---- permissions, plan, isolation
def test_permissions_plan_gate_and_isolation(rig, client, Session):
    free = Env(client, Session, rig.aws, "Free", plan="free")
    for method, p, kw in [("get", "/security/backups/sandbox", {}), ("put", "/security/backups/sandbox", {"json": {"account_id": SBX, "role_arn": SBX_ARN, "region": "x"}}),
                          ("post", "/security/backups/sandbox/verify", {}), ("delete", "/security/backups/sandbox", {}),
                          ("get", "/security/backups/restore-tests", {}), ("post", "/security/backups/1/restore-test", {})]:
        assert getattr(client, method)(p, headers=rig.env.emp, **kw).status_code == 403, p
        assert getattr(client, method)(p, **kw).status_code in (401, 403), p
        assert getattr(client, method)(p, headers=free.admin, **kw).status_code == 403, p
    rig.ready()
    aid = rig.request().json()["action_id"]
    other = Env(client, Session, rig.aws, "B")
    assert client.get("/security/backups/sandbox", headers=other.admin).json()["connected"] is False
    assert client.get("/security/backups/restore-tests", headers=other.admin).json() == []
    assert client.post(f"/security/backups/{rig.rid}/restore-test", headers=other.admin).status_code == 404
    assert client.post("/security/backups/sandbox/verify", headers=other.admin).status_code == 404
    assert client.get("/security/backups/restore-tests", headers=rig.env.admin).json()[0]["status"] == "requested"
    assert aid and ADMIN
