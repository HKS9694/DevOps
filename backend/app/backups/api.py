"""Backup Restore Verifier endpoints (company admin, plan with the `backups` module). Everything here is read-only
toward the customer's cloud."""
import os
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.auth import current_user
from app.backups import checks as C
from app.backups import restore as R
from app.backups import service as S
from app.backups.records import TYPES
from app.backups.report import build_pdf
from app.deps import get_aws_connector, get_db, get_sandbox_connector
from app.security_core.plans import module_enabled
from app.services import audit

router = APIRouter(prefix="/security/backups")
MIN_SYNC_GAP = timedelta(seconds=60)
ERRORS = {"not_found": (404, "resource not found"), "invalid": (422, f"hours must be between {C.FRESHNESS_LIMITS[0]} and {C.FRESHNESS_LIMITS[1]}")}


def _fail(e: S.BackupError):
    status, msg = ERRORS[e.kind]
    raise HTTPException(status, msg) from None


def backups_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "backups"):
        raise HTTPException(403, "the Backup Restore Verifier is not included in this company's plan")
    return user


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def _out(r: m.BackupResource, freshness: int, now: datetime) -> dict:
    return {"id": r.id, "type": r.type, "name": r.name or r.arn, "region": r.region, "size_gb": round(r.size_gb, 1), "critical": S.critical(r),
            "critical_override": r.critical_override, "covered": r.covered, "last_ok": _iso(r.last_ok_at), "immutable": r.immutable,
            "cross_region": r.cross_region, "measured_restore_seconds": r.measured_restore_seconds,
            "checks": [{"code": c.code, "severity": c.severity, "title": c.title, "why": c.why, "fix": c.fix} for c in S.resource_checks(r, freshness, now)]}


def _view(db: Session, tenant_id: int) -> dict:
    s = S.settings_for(db, tenant_id)
    now = m.now()
    rows = db.scalars(select(m.BackupResource).where(m.BackupResource.tenant_id == tenant_id, m.BackupResource.status == "active").order_by(m.BackupResource.id)).all()
    last = db.scalar(select(m.SecurityScan).where(m.SecurityScan.tenant_id == tenant_id, m.SecurityScan.module == "backups").order_by(m.SecurityScan.id.desc()))
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    items = sorted((_out(r, s.freshness_hours, now) for r in rows), key=lambda i: (not i["critical"], min((rank[c["severity"]] for c in i["checks"]), default=9), i["id"]))
    return {"readiness": S.readiness(db, tenant_id, now), "resources": items, "last_scan": None if last is None else
            {"status": last.status, "reason": last.reason, "finished_at": _iso(last.finished_at)},
            "unreadable": [] if last is None or last.reason != "partial_read" else ["some services (see the scan reason)"]}


@router.get("")
def inventory(response: Response, type: str | None = None, only_gaps: bool = False, limit: int = 50, offset: int = 0,
              user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    if type not in (None, *TYPES) or not (1 <= limit <= 200) or offset < 0:
        raise HTTPException(422, "invalid filter")
    items = _view(db, user.tenant_id)["resources"]
    items = [i for i in items if type in (None, i["type"]) and (not only_gaps or i["checks"])]
    response.headers["X-Total-Count"] = str(len(items))
    db.commit()
    return items[offset:offset + limit]


@router.get("/summary")
def summary(user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    v = _view(db, user.tenant_id)
    db.commit()
    return {"readiness": v["readiness"], "last_scan": v["last_scan"], "gaps": sum(len(i["checks"]) for i in v["resources"])}


class SettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    freshness_hours: int


@router.put("/settings")
def put_settings(body: SettingsIn, user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    try:
        s = S.update_settings(db, user.tenant_id, user.email, body.freshness_hours)
    except S.BackupError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"freshness_hours": s.freshness_hours}


@router.post("/sync")
def sync_now(user: m.User = Depends(backups_admin), db: Session = Depends(get_db), aws=Depends(get_aws_connector)):
    last = db.scalar(select(m.SecurityScan.finished_at).where(m.SecurityScan.tenant_id == user.tenant_id, m.SecurityScan.module == "backups")
                     .order_by(m.SecurityScan.id.desc()))
    if last is not None:
        last = last if last.tzinfo else last.replace(tzinfo=timezone.utc)
        if m.now() - last < MIN_SYNC_GAP:
            raise HTTPException(429, "a check ran a moment ago; try again in a minute")
    out = S.sync(db, user.tenant_id, aws)
    audit(db, user.tenant_id, user.email, "backups.sync_requested", "tenant", user.tenant_id, out["status"])
    db.commit()
    return out


class CriticalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    critical: bool | None = None          # null = back to the default rule


@router.put("/{resource_id}/critical")
def set_critical(resource_id: int, body: CriticalIn, user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    try:
        r = S.set_critical(db, user.tenant_id, resource_id, body.critical, user.email)
    except S.BackupError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"id": r.id, "critical": S.critical(r), "critical_override": r.critical_override}


@router.get("/report")
def report(user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    v = _view(db, user.tenant_id)
    company = db.get(m.Tenant, user.tenant_id).name
    pdf = build_pdf(v, company, m.now().strftime("%Y-%m-%d %H:%M UTC"))
    audit(db, user.tenant_id, user.email, "backups.report_exported", "tenant", user.tenant_id, f"{len(pdf)} bytes")
    db.commit()
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": 'attachment; filename="ransomware-readiness-report.pdf"',
                                                                "Cache-Control": "no-store"})


# ---------------------------------------------------------------- test restore (opt-in)
RESTORE_ERRORS = {
    "not_found": (404, "resource not found"), "no_sandbox": (409, "connect a sandbox account first; test restores run only there"),
    "not_rds": (409, "test restores support RDS databases only for now"), "no_snapshot": (409, "no good snapshot with a reference was found for this database yet"),
    "too_large": (409, f"this database is larger than the {R.MAX_RESTORE_GB} GB limit for a test restore"),
    "busy": (409, "a test restore for this database is already in progress"),
    "no_approver": (409, "a second administrator is needed to approve; ask a human on the IT team to handle it"),
    "invalid": (422, "invalid input"), "same_account": (409, "the sandbox must be a different AWS account from the one being checked"),
    "not_connected": (409, "the sandbox is not connected"),
}


def _rfail(e: R.RestoreError):
    status, msg = RESTORE_ERRORS[e.kind]
    raise HTTPException(status, e.detail or msg) from None


def _sandbox_out(c: m.SandboxConnection | None) -> dict:
    trust = os.environ.get("WATCHDOG_AWS_ACCOUNT_ID", "") or None
    if c is None:
        return {"connected": False, "trust_account_id": trust}
    return {"connected": c.status == "connected", "status": c.status, "account_id": c.account_id, "role_arn": c.role_arn, "region": c.region,
            "external_id": crypto.decrypt(c.external_id_enc), "reasons": [x for x in (c.reason or "").split(",") if x],
            "last_checked_at": _iso(c.last_checked_at), "trust_account_id": trust}


class SandboxIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_id: str
    role_arn: str
    region: str


@router.get("/sandbox")
def get_sandbox(user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    return _sandbox_out(R.get_sandbox(db, user.tenant_id))


@router.put("/sandbox")
def put_sandbox(body: SandboxIn, user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    try:
        c = R.connect_sandbox(db, user.tenant_id, user.email, body.account_id, body.role_arn, body.region)
    except R.RestoreError as e:
        db.rollback()
        _rfail(e)
    db.commit()
    return _sandbox_out(c)


@router.post("/sandbox/verify")
def verify_sandbox(user: m.User = Depends(backups_admin), db: Session = Depends(get_db), connector=Depends(get_sandbox_connector)):
    if connector is None:
        raise HTTPException(503, "not available")
    c = R.get_sandbox(db, user.tenant_id)
    if c is None:
        raise HTTPException(404, "no sandbox connection")
    last = c.last_checked_at
    if last and m.now() - (last if last.tzinfo else last.replace(tzinfo=timezone.utc)) < timedelta(seconds=30):
        raise HTTPException(429, "please wait a moment before checking again")
    c.last_checked_at = m.now()
    db.commit()
    ok = R.check_sandbox(db, c, connector, user.email) is not None
    db.commit()
    return _sandbox_out(c) | {"ok": ok}


@router.delete("/sandbox")
def remove_sandbox(user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    if not R.disconnect_sandbox(db, user.tenant_id, user.email):
        raise HTTPException(404, "no sandbox connection")
    db.commit()
    return {"connected": False}


@router.get("/restore-tests")
def restore_tests(user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    names = {r.id: r.name for r in db.scalars(select(m.BackupResource).where(m.BackupResource.tenant_id == user.tenant_id))}
    return [{"id": t.id, "resource": names.get(t.resource_id, ""), "status": t.status, "reason": t.reason, "cleanup": t.cleanup,
             "measured_seconds": t.measured_seconds, "requested_by": t.requested_by, "created_at": _iso(t.created_at), "finished_at": _iso(t.finished_at)}
            for t in R.list_tests(db, user.tenant_id)]


@router.post("/{resource_id}/restore-test", status_code=201)
def request_restore_test(resource_id: int, user: m.User = Depends(backups_admin), db: Session = Depends(get_db)):
    """Only creates an approval request. Nothing is created in any account until another administrator approves."""
    try:
        t, a = R.request_restore(db, user, resource_id)
    except R.RestoreError as e:
        db.rollback()
        _rfail(e)
    db.commit()
    return {"test_id": t.id, "action_id": a.id, "status": t.status, "expires_at": _iso(a.expires_at)}
