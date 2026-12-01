"""Backup Restore Verifier: read-only sync, findings and the readiness numbers. Nothing here changes a customer's account."""
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.backups import checks as C
from app.backups.records import Inventory
from app.security_core import findings as F
from app.security_core import notify as security_notify
from app.security_core.adapters import record_scan
from app.services import audit
from app.watchdog.aws import AwsConnector, AwsError
from app.watchdog.service import check_connection, regions_for

MODULE = "backups"


class BackupError(Exception):
    """kind: not_found | invalid"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def settings_for(db: Session, tenant_id: int) -> m.BackupSettings:
    s = db.scalar(select(m.BackupSettings).where(m.BackupSettings.tenant_id == tenant_id))
    if s is None:
        s = m.BackupSettings(tenant_id=tenant_id)
        db.add(s)
        db.flush()
    return s


def update_settings(db: Session, tenant_id: int, actor: str, freshness_hours: int) -> m.BackupSettings:
    if not (C.FRESHNESS_LIMITS[0] <= freshness_hours <= C.FRESHNESS_LIMITS[1]):
        raise BackupError("invalid")
    s = settings_for(db, tenant_id)
    if s.freshness_hours != freshness_hours:
        s.freshness_hours = freshness_hours
        audit(db, tenant_id, actor, "backups.settings_changed", "backup_settings", s.id, f"freshness_hours={freshness_hours}")
        raise_findings(db, tenant_id, m.now())
    return s


def critical(r: m.BackupResource) -> bool:
    return C.is_critical(r.type, r.in_use, r.tagged_critical, r.critical_override)


def resource_checks(r: m.BackupResource, freshness_hours: int, now: datetime) -> list[C.Check]:
    if r.status != "active" or not critical(r):
        return []
    ok = _aware(r.last_ok_at)
    age = None if ok is None else max(0.0, (now - ok).total_seconds() / 3600)
    return C.evaluate(name=r.name or r.arn, type_=r.type, covered=r.covered, age_hours=age, last_failed=r.last_failed, immutable=r.immutable,
                      cross_region=r.cross_region, freshness_hours=freshness_hours)


def _unreliable(inv: Inventory) -> set[tuple[str, str]]:
    """(service, region) pairs we could not read. 'backup:<region>' makes every resource of that region unreliable."""
    out = set()
    for key in inv.errors:
        service, _, region = key.partition(":")
        out.add((service, region))
    return out


SERVICE_OF = {"rds": "rds", "dynamodb": "dynamodb", "efs": "efs", "ebs": "ebs", "s3": "s3"}


def _is_unreliable(unreliable: set[tuple[str, str]], type_: str, region: str) -> bool:
    return (SERVICE_OF[type_], "" if type_ == "s3" else region) in unreliable or ("backup", region) in unreliable


def sync(db: Session, tenant_id: int, aws: AwsConnector | None, now: datetime | None = None) -> dict:
    now = now or m.now()
    started = m.now()
    conn = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    if conn is None or aws is None:
        return {"status": "no_connection"}
    session = check_connection(db, conn, aws, "system")           # re-proves the role is read-only before anything is read
    if session is None:
        record_scan(db, tenant_id, MODULE, "failed", started, (conn.reason or "role_check_failed")[:40], 0)
        return {"status": "role_check_failed"}
    try:
        inv = session.backup_inventory(regions_for(conn))
    except AwsError as e:
        record_scan(db, tenant_id, MODULE, "failed", started, e.reason, 0)
        return {"status": "failed", "reason": e.reason}
    unreliable = _unreliable(inv)
    backups: dict[str, list] = {}
    for b in inv.backups:
        backups.setdefault(b.resource_arn, []).append(b)
    seen: set[str] = set()
    for rec in inv.resources:
        seen.add(rec.arn)
        r = db.scalar(select(m.BackupResource).where(m.BackupResource.tenant_id == tenant_id, m.BackupResource.arn == rec.arn))
        if r is None:
            r = m.BackupResource(tenant_id=tenant_id, arn=rec.arn, type=rec.type, first_seen_at=now)
            db.add(r)
        r.name, r.region, r.size_gb, r.tagged_critical, r.in_use, r.status, r.last_seen_at = rec.name[:200], rec.region, rec.size_gb, rec.tagged_critical, rec.in_use, "active", now
        if _is_unreliable(unreliable, rec.type, rec.region):
            continue                                              # keep what we knew; never invent a gap from a failed read
        bs = backups.get(rec.arn, [])
        good = [b for b in bs if b.ok]
        r.last_backup_at = max((b.created for b in bs), default=None)
        r.last_ok_at = max((b.created for b in good), default=None)
        latest = max(bs, key=lambda b: b.created, default=None)
        r.last_failed = bool(latest and not latest.ok)
        r.covered = rec.arn in inv.covered or bool(bs) or (rec.type == "s3" and rec.versioning)
        with_ref = [b for b in good if b.ref]
        r.latest_ref = max(with_ref, key=lambda b: b.created).ref if with_ref else None
        r.immutable = any(b.vault_locked for b in good) or (rec.type == "s3" and rec.object_lock)
        r.cross_region = any(b.region != rec.region for b in good) or (rec.type == "s3" and rec.replicated)
    db.flush()
    for r in db.scalars(select(m.BackupResource).where(m.BackupResource.tenant_id == tenant_id, m.BackupResource.status == "active")):
        if r.arn not in seen and not _is_unreliable(unreliable, r.type, r.region):
            r.status = "gone"
    db.flush()
    new = raise_findings(db, tenant_id, now)
    security_notify.queue_instant(db, tenant_id, new)
    partial = bool(inv.errors)
    record_scan(db, tenant_id, MODULE, "done", started, "partial_read" if partial else None, len(new))
    return {"status": "done", "resources": len(inv.resources), "new_findings": len(new), "unreadable": sorted(inv.errors)}


def raise_findings(db: Session, tenant_id: int, now: datetime) -> list[m.SecurityFinding]:
    s = settings_for(db, tenant_id)
    live: set[str] = set()
    new: list[m.SecurityFinding] = []
    for r in db.scalars(select(m.BackupResource).where(m.BackupResource.tenant_id == tenant_id)):
        for c in resource_checks(r, s.freshness_hours, now):
            key = f"backup:{r.id}:{c.code}"
            live.add(key)
            row, is_new = F.upsert_finding(db, tenant_id, MODULE, key, c.severity, c.title, c.why, c.fix, ("backup_resources", r.id), None, now=now)
            if is_new:
                new.append(row)
    for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == MODULE,
                                                        m.SecurityFinding.status.in_(F.ACTIVE))):
        if f.dedupe_key not in live and not f.dedupe_key.startswith("backup:restore:"):
            F.mark_fixed(db, tenant_id, MODULE, f.dedupe_key, now=now)
    return new


def get_resource(db: Session, tenant_id: int, resource_id: int) -> m.BackupResource:
    r = db.scalar(select(m.BackupResource).where(m.BackupResource.id == resource_id, m.BackupResource.tenant_id == tenant_id))
    if r is None:
        raise BackupError("not_found")
    return r


def set_critical(db: Session, tenant_id: int, resource_id: int, value: bool | None, actor: str) -> m.BackupResource:
    r = get_resource(db, tenant_id, resource_id)
    if r.critical_override != value:
        r.critical_override = value
        audit(db, tenant_id, actor, "backups.critical_changed", "backup_resource", r.id, {True: "critical", False: "not_critical", None: "default"}[value])
        raise_findings(db, tenant_id, m.now())
    return r


def readiness(db: Session, tenant_id: int, now: datetime | None = None) -> dict:
    now = now or m.now()
    s = settings_for(db, tenant_id)
    rows = [r for r in db.scalars(select(m.BackupResource).where(m.BackupResource.tenant_id == tenant_id, m.BackupResource.status == "active")) if critical(r)]
    passing = [r for r in rows if not resource_checks(r, s.freshness_hours, now)]
    est = [(r.name or r.arn, C.estimate_seconds(r.type, r.size_gb, r.measured_restore_seconds), r.measured_restore_seconds is not None) for r in rows]
    return {"critical_total": len(rows), "critical_ok": len(passing),
            "percent": round(100 * len(passing) / len(rows)) if rows else None, "recovery": C.recovery(est), "freshness_hours": s.freshness_hours}
