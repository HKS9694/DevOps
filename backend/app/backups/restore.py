"""Test restore (opt-in). Hard rules: never in the production account, never without a named approver's yes, never on a schedule,
only RDS snapshots in v1, always cleaned up and the cleanup verified.

The sandbox is a SEPARATE account and role the customer creates and names. A test restore costs a little money, so each run is an
approval request (ActionRequest 'restore_test'); the approver is another administrator of the company, never the requester."""
import fnmatch
import json
import secrets
import time
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.backups.records import TYPES  # noqa: F401  (documented list of resource types)
from app.backups.sandbox import ID_RE, RUN_PREFIX, SandboxConnector, SandboxSession
from app.integrations import ProviderError
from app.security_core import findings as F
from app.services import audit, notify
from app.watchdog.aws import AwsError
from app.watchdog.roles import ACCOUNT_RE, DATA_READ, READ_NAME, parse_role_arn

MAX_RESTORE_GB = 500
APPROVAL_TTL = timedelta(hours=24)
POLL_SECONDS = 30
TIMEOUT_SECONDS = 45 * 60
VERIFY_TRIES = 6

# What the sandbox role may do besides reading. Every one of these must be limited by a tag condition in the policy.
WRITE_ALLOWED = {
    "rds:restoredbinstancefromdbsnapshot", "rds:deletedbinstance", "rds:addtagstoresource", "rds:modifydbinstance",
}
EXTRA_READ_OK = {"rds:*describe*"}


class RestoreError(Exception):
    """kind: not_found | no_sandbox | not_rds | no_snapshot | too_large | busy | no_approver | invalid | same_account | not_connected"""

    def __init__(self, kind: str, detail: str = ""):
        super().__init__(kind)
        self.kind, self.detail = kind, detail


# ---------------------------------------------------------------- the sandbox connection
def get_sandbox(db: Session, tenant_id: int) -> m.SandboxConnection | None:
    return db.scalar(select(m.SandboxConnection).where(m.SandboxConnection.tenant_id == tenant_id))


def connect_sandbox(db: Session, tenant_id: int, actor: str, account_id: str, role_arn: str, region: str) -> m.SandboxConnection:
    arn = parse_role_arn(role_arn, account_id)
    if arn is None or not ACCOUNT_RE.match(account_id):
        raise RestoreError("invalid", "enter a 12-digit account id and the ARN of an IAM role in that account")
    if not region or len(region) > 20 or not all(c.islower() or c.isdigit() or c == "-" for c in region):
        raise RestoreError("invalid", "enter an AWS region such as ap-south-1")
    prod = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    if prod is not None and prod.account_id == account_id:
        raise RestoreError("same_account", "the sandbox must be a different AWS account from the one being checked")
    c = get_sandbox(db, tenant_id)
    if c is None:
        c = m.SandboxConnection(tenant_id=tenant_id, account_id=account_id, role_arn=arn, region=region, external_id_enc=crypto.encrypt(secrets.token_urlsafe(32)))
        db.add(c)
        db.flush()
        audit(db, tenant_id, actor, "sandbox.connection_added", "sandbox_connection", c.id, account_id)
    elif (c.account_id, c.role_arn, c.region) != (account_id, arn, region):
        c.account_id, c.role_arn, c.region, c.status, c.reason, c.last_checked_at = account_id, arn, region, "pending", None, None
        audit(db, tenant_id, actor, "sandbox.connection_changed", "sandbox_connection", c.id, account_id)
    return c


def disconnect_sandbox(db: Session, tenant_id: int, actor: str) -> bool:
    c = get_sandbox(db, tenant_id)
    if c is None:
        return False
    audit(db, tenant_id, actor, "sandbox.connection_removed", "sandbox_connection", c.id, c.account_id)
    db.delete(c)
    return True


def _statements(doc: dict) -> list[dict] | None:
    st = doc.get("Statement") if isinstance(doc, dict) else None
    st = [st] if isinstance(st, dict) else st
    return st if isinstance(st, list) and all(isinstance(x, dict) for x in st) else None


def sandbox_violations(docs) -> list[str]:
    """Policy-text check of the sandbox role, fail closed. Reads are fine (except data reads); anything that writes must be one of the few
    restore/cleanup actions AND carry a tag condition, so the role cannot touch resources we did not create."""
    out: list[str] = []
    for d in docs:
        st = _statements(d.document)
        if st is None:
            return ["unreadable_policy"]
        for s in st:
            if s.get("Effect") != "Allow":
                continue
            if "NotAction" in s or "NotResource" in s:
                out.append("not_action")
                continue
            acts = s.get("Action")
            acts = [acts] if isinstance(acts, str) else acts if isinstance(acts, list) else []
            tagged = "aws:resourcetag/" in json.dumps(s.get("Condition", {})).lower() or "aws:requesttag/" in json.dumps(s.get("Condition", {})).lower()
            for a in (x for x in acts if isinstance(x, str)):
                low = a.lower()
                if low == "*" or low.endswith(":*") and low.split(":")[0] not in ("rds",) or ":" not in low:
                    out.append(f"too_broad:{a}"[:60])
                elif any(fnmatch.fnmatchcase(dr.lower(), low) or fnmatch.fnmatchcase(low, dr.lower()) for dr in DATA_READ):
                    out.append(f"data_read:{a}"[:60])
                elif READ_NAME.match(a.split(":", 1)[1].replace("*", "X")):
                    continue
                elif low in WRITE_ALLOWED:
                    if not tagged:
                        out.append(f"needs_tag_condition:{a}"[:60])
                else:
                    out.append(f"not_allowed:{a}"[:60])
    return sorted(set(out))[:20]


def check_sandbox(db: Session, c: m.SandboxConnection, connector: SandboxConnector, actor: str) -> SandboxSession | None:
    prod = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == c.tenant_id))
    if prod is not None and prod.account_id == c.account_id:
        c.status, c.reason = "rejected", "same_account"
        audit(db, c.tenant_id, actor, "sandbox.verify_failed", "sandbox_connection", c.id, "same_account")
        return None
    try:
        session = connector.assume(c.account_id, c.role_arn, crypto.decrypt(c.external_id_enc))
        violations = sandbox_violations(session.role_policies())
    except AwsError as e:
        c.status, c.reason = "error", e.reason
        audit(db, c.tenant_id, actor, "sandbox.verify_failed", "sandbox_connection", c.id, e.reason)
        return None
    if violations:
        c.status, c.reason = "rejected", ",".join(violations)[:500]
        audit(db, c.tenant_id, actor, "sandbox.verify_failed", "sandbox_connection", c.id, f"rejected: {c.reason}"[:300])
        return None
    c.status, c.reason = "connected", None
    audit(db, c.tenant_id, actor, "sandbox.verified", "sandbox_connection", c.id, "connected")
    return session


# ---------------------------------------------------------------- asking for a test restore
ACTIVE = ("requested", "approved", "running")


def request_restore(db: Session, admin: m.User, resource_id: int) -> tuple[m.RestoreTest, m.ActionRequest]:
    r = db.scalar(select(m.BackupResource).where(m.BackupResource.id == resource_id, m.BackupResource.tenant_id == admin.tenant_id))
    if r is None or r.status != "active":
        raise RestoreError("not_found")
    sb = get_sandbox(db, admin.tenant_id)
    if sb is None or sb.status != "connected":
        raise RestoreError("no_sandbox")
    if r.type != "rds":
        raise RestoreError("not_rds")
    if not r.latest_ref:
        raise RestoreError("no_snapshot")
    if r.size_gb > MAX_RESTORE_GB:
        raise RestoreError("too_large")
    if db.scalar(select(m.RestoreTest.id).where(m.RestoreTest.tenant_id == admin.tenant_id, m.RestoreTest.resource_id == r.id, m.RestoreTest.status.in_(ACTIVE))):
        raise RestoreError("busy")
    approver = db.scalar(select(m.User).where(m.User.tenant_id == admin.tenant_id, m.User.is_admin.is_(True), m.User.id != admin.id).order_by(m.User.id))
    if approver is None:
        raise RestoreError("no_approver")
    t = m.Ticket(tenant_id=admin.tenant_id, requester_id=admin.id, category="security_alert", status="waiting_approval", classifier="rules",
                 text=f"Test restore of {r.name}: approval requested. It creates a temporary database in the sandbox account and deletes it afterwards.")
    db.add(t)
    db.flush()
    test = m.RestoreTest(tenant_id=admin.tenant_id, resource_id=r.id, requested_by=admin.email, status="requested")
    db.add(test)
    db.flush()
    a = m.ActionRequest(tenant_id=admin.tenant_id, ticket_id=t.id, action_type="restore_test", target_user_id=admin.id, requested_by_id=admin.id,
                        approver_id=approver.id, status="pending", expires_at=m.now() + APPROVAL_TTL,
                        params=json.dumps({"test_id": test.id, "resource_name": r.name[:100]}))
    db.add(a)
    db.flush()
    test.action_id = a.id
    audit(db, admin.tenant_id, admin.email, "action.requested", "action", a.id, f"restore_test test_id={test.id} approver_id={approver.id}")
    notify(db, admin.tenant_id, approver.id, t.id, "approval_requested", a.id)
    return test, a


def approve_restore(db: Session, a: m.ActionRequest) -> tuple[str, "callable"]:
    """Called from the approval flow on a yes. Marks the test approved; the actual run happens in the background AFTER the decision is committed."""
    params = json.loads(a.params or "{}")
    test = db.scalar(select(m.RestoreTest).where(m.RestoreTest.id == int(params.get("test_id", 0)), m.RestoreTest.tenant_id == a.tenant_id))
    if test is None or test.action_id != a.id or test.status != "requested":
        raise ProviderError("invalid_request")
    test.status = "approved"
    audit(db, a.tenant_id, "system", "restore.approved", "restore_test", test.id)
    tid = test.id

    def start():
        from app import deps
        deps.get_queue().enqueue(run_restore_job, tid)
    return "The test restore was approved and starts shortly. You will be told the result.", start


# ---------------------------------------------------------------- running it
def run_restore_job(test_id: int) -> dict:
    """Job body (importable by RQ workers)."""
    from app import deps
    from app.db import SessionLocal
    connector = deps.get_sandbox_connector()
    if connector is None:
        return {"skipped": "not configured"}
    with SessionLocal() as db:
        return run_restore(db, test_id, connector)


def process_pending(db: Session, connector: SandboxConnector, older_than: timedelta = timedelta(minutes=10)) -> list[dict]:
    """Safety net for the daily job: runs approved tests that were never started (for example the worker was down)."""
    cutoff = m.now() - older_than
    out = []
    for t in db.scalars(select(m.RestoreTest).where(m.RestoreTest.status == "approved", m.RestoreTest.created_at < cutoff)):
        out.append(run_restore(db, t.id, connector))
    return out


def _action(db: Session, test: m.RestoreTest) -> m.ActionRequest | None:
    if not test.action_id:
        return None
    return db.scalar(select(m.ActionRequest).where(m.ActionRequest.id == test.action_id, m.ActionRequest.tenant_id == test.tenant_id))


def _finish(db: Session, test: m.RestoreTest, status: str, reason: str | None, seconds: int | None, resource: m.BackupResource) -> None:
    test.status, test.reason, test.measured_seconds, test.finished_at = status, reason, seconds, m.now()
    a = _action(db, test)
    if a is None:
        return
    t = db.scalar(select(m.Ticket).where(m.Ticket.id == a.ticket_id, m.Ticket.tenant_id == test.tenant_id))
    if status == "succeeded":
        mins = max(1, round((seconds or 0) / 60))
        text = f"Test restore of {resource.name} worked: the restored database was available after about {mins} minutes and was deleted again."
        t.status, t.resolved_at = "resolved", m.now()
    else:
        text = f"Test restore of {resource.name} did not complete ({(reason or 'failed').replace('_', ' ')}). Nothing was changed in your production account."
        t.status = "escalated"
    notify(db, test.tenant_id, t.requester_id, t.id, "restore_result", a.id, text[:500])


def run_restore(db: Session, test_id: int, connector: SandboxConnector, sleep=time.sleep, clock=time.monotonic,
                poll: int = POLL_SECONDS, timeout: int = TIMEOUT_SECONDS) -> dict:
    test = db.get(m.RestoreTest, test_id)
    if test is None or test.status != "approved":
        return {"skipped": "not approved"}
    a = _action(db, test)
    resource = db.scalar(select(m.BackupResource).where(m.BackupResource.id == test.resource_id, m.BackupResource.tenant_id == test.tenant_id))
    sb = get_sandbox(db, test.tenant_id)
    # every precondition is re-checked at the moment of running: approval recorded, sandbox still opted in and still tightly scoped
    if a is None or a.status != "done" or resource is None or sb is None:
        return {"skipped": "preconditions"}
    test.status = "running"
    audit(db, test.tenant_id, "system", "restore.started", "restore_test", test.id)
    db.commit()
    session = check_sandbox(db, sb, connector, "system")
    if session is None or not resource.latest_ref:
        _finish(db, test, "failed", "sandbox_not_ready" if session is None else "no_snapshot", None, resource)
        test.cleanup = "done"                                     # nothing was created
        db.commit()
        return {"status": "failed", "reason": test.reason}
    instance = f"{RUN_PREFIX}{test.id}-{secrets.token_hex(3)}"
    assert ID_RE.match(instance)
    status, reason, seconds = "failed", "restore_failed", None
    started = clock()
    try:
        session.restore_rds(resource.latest_ref, instance, sb.region, f"test-{test.id}")
        while True:
            state = session.rds_status(instance, sb.region)
            if state == "available":
                status, reason, seconds = "succeeded", None, int(clock() - started)
                break
            if state in ("failed", "missing"):
                reason = "restore_failed"
                break
            if clock() - started > timeout:
                reason = "timeout"
                break
            sleep(poll)
    except AwsError as e:
        reason = e.reason
    finally:
        cleanup_ok = _cleanup(session, test, instance, sb.region, sleep)
    test.cleanup = "done" if cleanup_ok else "failed"
    if not cleanup_ok:
        F.upsert_finding(db, test.tenant_id, "backups", f"backup:restore:{test.id}", "critical", f"A test restore left a database behind: {instance}",
                         "The test restore could not delete what it created in your sandbox account, so it keeps running and costing money.",
                         f"In the sandbox account open RDS and delete the instance named {instance}.", ("restore_tests", test.id), None)
        audit(db, test.tenant_id, "system", "restore.cleanup_failed", "restore_test", test.id, instance)
    else:
        audit(db, test.tenant_id, "system", "restore.cleanup_verified", "restore_test", test.id)
    if status == "succeeded":
        resource.measured_restore_seconds = seconds
    audit(db, test.tenant_id, "system", f"restore.{status}", "restore_test", test.id, reason or "ok")
    _finish(db, test, status, reason, seconds, resource)
    db.commit()
    return {"status": status, "reason": reason, "cleanup": test.cleanup, "seconds": seconds}


def _cleanup(session: SandboxSession, test: m.RestoreTest, instance: str, region: str, sleep) -> bool:
    """Delete what we named, then verify nothing with this run's prefix is left. Never raises."""
    for _ in range(VERIFY_TRIES):
        try:
            for left in session.leftovers(test.id, region) + [instance]:
                if left.startswith(f"{RUN_PREFIX}{test.id}-"):
                    session.delete_rds(left, region)
            if not session.leftovers(test.id, region):
                return True
        except AwsError:
            pass
        sleep(1)
    return False


def list_tests(db: Session, tenant_id: int, limit: int = 20) -> list[m.RestoreTest]:
    return list(db.scalars(select(m.RestoreTest).where(m.RestoreTest.tenant_id == tenant_id).order_by(m.RestoreTest.id.desc()).limit(limit)))


