"""Scan schedules on top of the database: create and change them, and the tick job that starts due scans.

The tick runs every few minutes (infra: EventBridge Scheduler, `python -m app.jobs schedule-tick`). For each
company with a due schedule it queues ONE scan, moves next_run_at to the next slot after now (a long outage
gives a single catch-up scan, never one per missed slot), and never starts a second scan while one is running.
Nothing here touches a customer account; the scan itself is read-only (see watchdog/service.py).
"""
import os
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import models as m
from app.cloud import schedule as sch
from app.security_core.plans import enabled_clause
from app.services import audit
from app.watchdog.service import ScanRefused, min_interval, precheck

RETRY_WINDOW = timedelta(minutes=30)       # a scan that is still running: try again each tick for this long
RUN_KEEP = timedelta(days=90)


def jitter_minutes() -> int:
    try:
        return max(0, min(30, int(os.environ.get("WATCHDOG_SCHEDULE_JITTER_MINUTES", "5"))))
    except ValueError:
        return 5


def tenant_zone(tenant: m.Tenant):
    try:
        return sch.zone(tenant.timezone or "UTC")
    except sch.ScheduleError:
        return sch.zone("UTC")


def _next(row: m.ScanSchedule, tenant: m.Tenant, now, last_run_at=None):
    return sch.next_run(sch.spec_of(row), tenant_zone(tenant), now, last_run_at) + sch.jitter(row.id, jitter_minutes())


def describe(spec: sch.Spec) -> str:
    """A short, non-secret summary for the audit log."""
    if spec.frequency == "interval":
        return f"every {spec.interval_hours}h"
    extra = {"weekly": " on " + ",".join(map(str, spec.weekdays)), "monthly": " " + spec.month_rule}.get(spec.frequency, "")
    return f"{spec.frequency}{extra} at {','.join(spec.times)}"[:300]


def set_schedule(db: Session, tenant_id: int, kind: str, spec: sch.Spec, actor: str) -> m.ScanSchedule:
    if kind not in sch.KINDS:
        raise sch.ScheduleError("invalid_kind")
    tenant = db.get(m.Tenant, tenant_id)
    row = db.scalar(select(m.ScanSchedule).where(m.ScanSchedule.tenant_id == tenant_id, m.ScanSchedule.kind == kind))
    created = row is None
    if created:
        row = m.ScanSchedule(tenant_id=tenant_id, kind=kind, frequency=spec.frequency, times="")
        db.add(row)
    row.frequency, row.times = spec.frequency, ",".join(spec.times)
    row.weekdays, row.month_rule = ",".join(map(str, spec.weekdays)), spec.month_rule
    row.interval_hours, row.enabled, row.updated_by = spec.interval_hours, True, actor[:320]
    db.flush()
    row.next_run_at = _next(row, tenant, m.now(), row.last_run_at)
    audit(db, tenant_id, actor, "schedule.created" if created else "schedule.changed", "scan_schedule", row.id,
          f"{kind}: {describe(spec)}")
    return row


def apply_defaults(db: Session, tenant_id: int, actor: str) -> bool:
    """Switch on the standard schedules when a company's first AWS connection succeeds: security every day at 03:00 and
    cost every Monday at 03:00, in the company's time zone. Does nothing if the company already has any schedule
    (their choice, or a pause, is never overwritten). Returns whether it created them."""
    if db.scalar(select(m.ScanSchedule.id).where(m.ScanSchedule.tenant_id == tenant_id).limit(1)) is not None:
        return False
    gap = min_interval()
    set_schedule(db, tenant_id, "security", sch.parse("daily", ["03:00"], None, None, None, gap), actor)
    set_schedule(db, tenant_id, "cost", sch.parse("weekly", ["03:00"], [0], None, None, gap), actor)
    audit(db, tenant_id, actor, "aws.defaults_applied", "scan_schedule", None, "security daily 03:00, cost weekly Monday 03:00")
    return True


def set_enabled(db: Session, row: m.ScanSchedule, enabled: bool, actor: str) -> None:
    if row.enabled == enabled:
        return
    row.enabled, row.updated_by = enabled, actor[:320]
    row.next_run_at = _next(row, db.get(m.Tenant, row.tenant_id), m.now(), row.last_run_at) if enabled else None
    audit(db, row.tenant_id, actor, "schedule.resumed" if enabled else "schedule.paused", "scan_schedule", row.id, row.kind)


def set_timezone(db: Session, tenant_id: int, name: str, actor: str) -> None:
    sch.zone(name)                                                     # raises ScheduleError("invalid_timezone")
    tenant = db.get(m.Tenant, tenant_id)
    if tenant.timezone == name:
        return
    tenant.timezone = name
    audit(db, tenant_id, actor, "tenant.timezone_changed", "tenant", tenant_id, name)
    now = m.now()
    for row in db.scalars(select(m.ScanSchedule).where(m.ScanSchedule.tenant_id == tenant_id, m.ScanSchedule.enabled.is_(True))):
        row.next_run_at = _next(row, tenant, now, row.last_run_at)      # the same wall-clock times, in the new zone


def _record(db: Session, row: m.ScanSchedule, status: str, reason: str | None, now) -> None:
    db.add(m.ScanScheduleRun(tenant_id=row.tenant_id, schedule_id=row.id, kind=row.kind, at=now, status=status, reason=reason))
    row.last_status = status if not reason else f"{status}:{reason}"[:40]
    audit(db, row.tenant_id, "system", {"ran": "schedule.run_finished"}.get(status, f"schedule.run_{status}"), "scan_schedule",
          row.id, f"{row.kind}{': ' + reason if reason else ''}")


def tick(db: Session, enqueue: Callable, now=None, limit: int | None = None) -> dict:
    """Starts due scans. `enqueue(tenant_id, kinds, schedule_ids)` queues the job (see queue.run_scheduled_scan)."""
    now = now or m.now()
    limit = limit or int(os.environ.get("SCHEDULE_TICK_MAX_PER_RUN", "200"))
    out = {"due": 0, "queued": 0, "skipped": 0, "retry": 0, "initialised": 0, "failed": 0}
    rows = db.scalars(
        select(m.ScanSchedule).join(m.Tenant, m.Tenant.id == m.ScanSchedule.tenant_id)
        .where(m.ScanSchedule.enabled.is_(True), enabled_clause("cloud"),
               m.ScanSchedule.tenant_id.in_(select(m.AwsConnection.tenant_id).union(select(m.CloudConnection.tenant_id))))
        .where((m.ScanSchedule.next_run_at.is_(None)) | (m.ScanSchedule.next_run_at <= now))
        .order_by(m.ScanSchedule.next_run_at, m.ScanSchedule.id).limit(limit)).all()
    by_tenant: dict[int, list[m.ScanSchedule]] = {}
    for r in rows:
        if r.next_run_at is None:                      # created by the migration backfill: set the first slot, do not scan now
            r.next_run_at = _next(r, db.get(m.Tenant, r.tenant_id), now, r.last_run_at)
            out["initialised"] += 1
        else:
            by_tenant.setdefault(r.tenant_id, []).append(r)
    db.commit()
    for tid, due in by_tenant.items():
        out["due"] += len(due)
        try:
            tenant = db.get(m.Tenant, tid)
            go: list[m.ScanSchedule] = []
            for r in due:
                try:
                    precheck(db, tid, kinds=(r.kind,), now=now)
                except ScanRefused as e:
                    waited = now - (r.next_run_at if r.next_run_at.tzinfo else r.next_run_at.replace(tzinfo=now.tzinfo))
                    if e.reason == "already_running" and waited < RETRY_WINDOW:
                        out["retry"] += 1                # leave it due: the next tick tries again
                        continue
                    _record(db, r, "skipped", e.reason, now)
                    r.next_run_at = _next(r, tenant, now, now)
                    out["skipped"] += 1
                    continue
                go.append(r)
            if go:
                for r in go:
                    audit(db, tid, "system", "schedule.run_started", "scan_schedule", r.id, r.kind)
                    r.last_run_at, r.last_status = now, "queued"
                    r.next_run_at = _next(r, tenant, now, now)
                db.commit()
                enqueue(tid, sorted({r.kind for r in go}), [r.id for r in go])
                out["queued"] += 1
            else:
                db.commit()
        except Exception:  # noqa: BLE001 - one company's failure never stops the others
            db.rollback()
            out["failed"] += 1
    return out


def run_due(db: Session, tenant_id: int, kinds: list[str], schedule_ids: list[int], scan: Callable) -> str:
    """The job body: runs the scan for the schedules the tick queued and records a failure or refusal on them.
    `scan(db, tenant_id, kinds)` runs the scan and returns the WatchdogScan; it may raise ScanRefused."""
    status, reason = "ran", None
    try:
        s = scan(db, tenant_id, tuple(kinds))
        if s.status == "failed":
            status, reason = "failed", (s.reason or "scan_failed")[:40]
    except ScanRefused as e:
        status, reason = "skipped", e.reason
    except Exception:  # noqa: BLE001
        db.rollback()
        status, reason = "failed", "error"
    now = m.now()
    for r in db.scalars(select(m.ScanSchedule).where(m.ScanSchedule.tenant_id == tenant_id, m.ScanSchedule.id.in_(schedule_ids))):
        if r.kind in kinds:
            _record(db, r, status, reason, now)
    db.commit()
    return status


def purge(db: Session, now=None) -> int:
    """Deletes schedule run records older than 90 days. (The audit log keeps its own, append-only, rows.)"""
    cutoff = (now or m.now()) - RUN_KEEP
    n = db.execute(delete(m.ScanScheduleRun).where(m.ScanScheduleRun.at < cutoff)).rowcount or 0  # destructive-ok: 90-day retention of run records
    db.commit()
    return n


__all__ = ["set_schedule", "set_enabled", "set_timezone", "tick", "run_due", "purge", "min_interval", "describe", "tenant_zone"]
