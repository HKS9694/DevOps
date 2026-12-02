"""Scan schedules, tenant side. Company admin + Cloud Watchdog switched on, like the rest of the module.
Every query filters by the caller's tenant. Setting a schedule only decides WHEN our read-only scan runs;
it never touches a customer account."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.cloud import schedule as sch
from app.cloud import scheduler
from app.deps import get_db
from app.watchdog.service import min_interval
from app.watchdog_api import watchdog_admin

router = APIRouter(prefix="/security/cloud")

MESSAGES = {
    "invalid_kind": "kind must be security or cost",
    "invalid_frequency": "choose daily, weekly, monthly or every N hours",
    "invalid_times": "give between 1 and 6 times",
    "invalid_time": "times look like 03:00 (24-hour clock)",
    "invalid_weekdays": "choose at least one day of the week",
    "invalid_month_rule": "choose a day of the month, the first weekday of the month, or the last day",
    "invalid_interval": "the interval must be a whole number of hours, up to 744",
    "too_frequent": "scans of one kind must be further apart than the minimum gap",
    "invalid_timezone": "unknown time zone; use a name like Asia/Kolkata or Europe/London",
}
COST_NOTE = "AWS bills about $0.01 for each cost-data request, and each cost scan makes one."


def _fail(e: sch.ScheduleError):
    raise HTTPException(422, MESSAGES.get(e.code, "invalid schedule")) from None


def _out(row: m.ScanSchedule) -> dict:
    spec = sch.spec_of(row)
    return {"kind": row.kind, "enabled": row.enabled, "frequency": row.frequency, "times": list(spec.times),
            "weekdays": list(spec.weekdays), "month_rule": row.month_rule, "interval_hours": row.interval_hours,
            "next_run_at": row.next_run_at.isoformat() if row.next_run_at else None,
            "last_run_at": row.last_run_at.isoformat() if row.last_run_at else None, "last_status": row.last_status,
            "runs_per_month": sch.runs_per_month(spec), "cost_note": COST_NOTE if row.kind == "cost" else None}


def _mine(db: Session, user: m.User, kind: str) -> m.ScanSchedule:
    if kind not in sch.KINDS:
        raise HTTPException(404, "unknown schedule")
    row = db.scalar(select(m.ScanSchedule).where(m.ScanSchedule.tenant_id == user.tenant_id, m.ScanSchedule.kind == kind))
    if row is None:
        raise HTTPException(404, "no schedule of that kind")
    return row


@router.get("/schedules")
def list_schedules(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(m.ScanSchedule).where(m.ScanSchedule.tenant_id == user.tenant_id).order_by(m.ScanSchedule.kind)).all()
    tenant = db.get(m.Tenant, user.tenant_id)
    return {"timezone": tenant.timezone, "min_gap_hours": min_interval().total_seconds() / 3600,
            "schedules": [_out(r) for r in rows]}


class ScheduleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    frequency: str
    times: list[str] | None = None
    weekdays: list[int] | None = None
    month_rule: str | None = None
    interval_hours: int | None = None


@router.put("/schedules/{kind}")
def put_schedule(kind: str, body: ScheduleIn, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    try:
        spec = sch.parse(body.frequency, body.times, body.weekdays, body.month_rule, body.interval_hours, min_interval())
        row = scheduler.set_schedule(db, user.tenant_id, kind, spec, user.email)
    except sch.ScheduleError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return _out(row)


@router.post("/schedules/{kind}/pause")
def pause(kind: str, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    row = _mine(db, user, kind)
    scheduler.set_enabled(db, row, False, user.email)
    db.commit()
    return _out(row)


@router.post("/schedules/{kind}/resume")
def resume(kind: str, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    row = _mine(db, user, kind)
    scheduler.set_enabled(db, row, True, user.email)
    db.commit()
    return _out(row)


@router.get("/schedules-runs")
def runs(limit: int = 10, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    if not 1 <= limit <= 50:
        raise HTTPException(422, "invalid paging")
    rows = db.scalars(select(m.ScanScheduleRun).where(m.ScanScheduleRun.tenant_id == user.tenant_id)
                      .order_by(m.ScanScheduleRun.id.desc()).limit(limit)).all()
    return [{"kind": r.kind, "at": r.at.isoformat(), "status": r.status, "reason": r.reason} for r in rows]


class TimezoneIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timezone: str


@router.put("/timezone")
def put_timezone(body: TimezoneIn, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    try:
        scheduler.set_timezone(db, user.tenant_id, body.timezone, user.email)
    except sch.ScheduleError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"timezone": db.get(m.Tenant, user.tenant_id).timezone}
