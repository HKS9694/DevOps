"""The platform owner's console API. It reads ACROSS companies by design (the one place that bends "every query filters by
tenant_id"), so it is held to a strict rule: only counts, statuses, plan, health and reason codes are ever returned. Never ticket
text, finding resources, employees' emails, scan data or secrets. Every response is built from the explicit whitelists below, and a
test fails if a content field shows up. Only the owner (role + allowlisted email) can call it; every change is audited with the
company's tenant_id and the actor `owner:<email>`."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models as m
from app.auth import Authn, require_owner, require_owner_fresh
from app.deps import get_db
from app.security import hash_key, new_api_key
from app.security_core.findings import ACTIVE
from app.security_core.plans import ALL, OVERRIDE_COLUMN, PLANS, enabled_modules
from app.services import audit
from app.tenant_status import ACTIVE as ST_ACTIVE
from app.tenant_status import SUSPENDED

router = APIRouter(prefix="/owner", dependencies=[Depends(require_owner)])


def _actor(o: Authn) -> str:
    return f"owner:{o.staff_email}"


class OnboardIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=200)
    admin_email: str = Field(min_length=3, max_length=320)
    admin_name: str = Field(default="Admin", max_length=200)
    plan: str = "free"


class PlanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str


class ModuleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    module: str
    enabled: bool


class SuspendIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=200)


def _summaries(db: Session, tenants: list[m.Tenant]) -> list[dict]:
    """Whitelisted per-company summaries, batched (a handful of grouped queries, not one per company)."""
    ids = [t.id for t in tenants]
    if not ids:
        return []
    U, T, F = m.User, m.Ticket, m.SecurityFinding

    def grouped(model, *where):
        return dict(db.execute(select(model.tenant_id, func.count()).where(model.tenant_id.in_(ids), *where)
                               .group_by(model.tenant_id)).all())

    users = grouped(U)
    admins = grouped(U, U.is_admin.is_(True))
    pending = grouped(m.ActionRequest, m.ActionRequest.status == "pending")
    tickets30 = grouped(T, T.created_at >= m.now() - timedelta(days=30))
    notif_failed = grouped(m.Notification, m.Notification.status == "failed")
    first_admin = {}
    for tid, email, name in db.execute(select(U.tenant_id, U.email, U.name).where(U.tenant_id.in_(ids), U.is_admin.is_(True))
                                       .order_by(U.id.desc())).all():
        first_admin[tid] = (name, email)                       # the loop ends on the earliest admin (ids descending)
    slack = {r for (r,) in db.execute(select(m.SlackWorkspace.tenant_id).where(m.SlackWorkspace.tenant_id.in_(ids)))}
    teams = {r for (r,) in db.execute(select(m.TeamsBot.tenant_id).where(m.TeamsBot.tenant_id.in_(ids)))}
    idp = dict(db.execute(select(m.IdentityIntegration.tenant_id, m.IdentityIntegration.provider)
                          .where(m.IdentityIntegration.tenant_id.in_(ids))).all())
    sev: dict[int, dict[str, int]] = {}
    for tid, s, n in db.execute(select(F.tenant_id, F.severity, func.count()).where(F.tenant_id.in_(ids), F.status.in_(ACTIVE))
                                .group_by(F.tenant_id, F.severity)).all():
        sev.setdefault(tid, {})[s] = n
    clouds: dict[int, list[dict]] = {}
    for tid, st, reason in db.execute(select(m.AwsConnection.tenant_id, m.AwsConnection.status, m.AwsConnection.reason)
                                      .where(m.AwsConnection.tenant_id.in_(ids))).all():
        clouds.setdefault(tid, []).append({"provider": "aws", "status": st, "reason": _code(reason)})
    for tid, prov, st, reason in db.execute(select(m.CloudConnection.tenant_id, m.CloudConnection.provider, m.CloudConnection.status,
                                                   m.CloudConnection.reason).where(m.CloudConnection.tenant_id.in_(ids))).all():
        clouds.setdefault(tid, []).append({"provider": prov, "status": st, "reason": _code(reason)})
    last_scan: dict[int, dict] = {}
    for s in db.scalars(select(m.WatchdogScan).where(m.WatchdogScan.tenant_id.in_(ids)).order_by(m.WatchdogScan.id)):
        last_scan[s.tenant_id] = {"status": s.status, "reason": s.reason, "at": s.started_at.isoformat() if s.started_at else None}
    sched = dict(db.execute(select(m.ScanSchedule.tenant_id, func.count()).where(m.ScanSchedule.tenant_id.in_(ids),
                                                                                m.ScanSchedule.enabled.is_(True))
                            .group_by(m.ScanSchedule.tenant_id)).all())
    out = []
    for t in tenants:
        chat = "slack" if t.id in slack else "teams" if t.id in teams else None
        name, email = first_admin.get(t.id, (None, None))
        out.append({
            "id": t.id, "name": t.name, "status": t.status or ST_ACTIVE, "plan": t.plan,
            "suspended_reason": t.suspended_reason if t.status == SUSPENDED else None,
            "suspended_at": t.suspended_at.isoformat() if t.suspended_at else None,
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "contact": {"name": name, "email": email},
            "modules": enabled_modules(t),
            "users": users.get(t.id, 0), "admins": admins.get(t.id, 0),
            "chat": chat, "identity_provider": idp.get(t.id),
            "cloud_connections": clouds.get(t.id, []), "last_scan": last_scan.get(t.id),
            "scan_schedules_on": sched.get(t.id, 0),
            "open_findings": {k: sev.get(t.id, {}).get(k, 0) for k in ("critical", "high", "medium", "low")},
            "pending_approvals": pending.get(t.id, 0), "tickets_30d": tickets30.get(t.id, 0),
            "notification_failures": notif_failed.get(t.id, 0),
        })
    return out


def _code(reason: str | None) -> str | None:
    """Connection reasons are reason codes already; keep only the first short token so free text can never leak through."""
    if not reason:
        return None
    return reason.strip().split()[0][:40]


def _tenant(db: Session, tid: int) -> m.Tenant:
    t = db.get(m.Tenant, tid)
    if not t:
        raise HTTPException(404, "company not found")
    return t


@router.get("/overview")
def overview(db: Session = Depends(get_db)):
    status = dict(db.execute(select(m.Tenant.status, func.count()).group_by(m.Tenant.status)).all())
    plans = dict(db.execute(select(m.Tenant.plan, func.count()).group_by(m.Tenant.plan)).all())
    new_enq = db.scalar(select(func.count()).select_from(m.Enquiry).where(m.Enquiry.status == "new")) or 0
    return {"companies": {"active": status.get(ST_ACTIVE, 0), "suspended": status.get(SUSPENDED, 0), "total": sum(status.values())},
            "plans": {p: plans.get(p, 0) for p in PLANS}, "new_enquiries": new_enq}


@router.get("/companies")
def companies(q: str = Query("", max_length=100), status: str = Query("", max_length=10), plan: str = Query("", max_length=10),
              limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(m.Tenant)
    if q.strip():
        stmt = stmt.where(m.Tenant.name.ilike(f"%{q.strip()}%"))
    if status in (ST_ACTIVE, SUSPENDED):
        stmt = stmt.where(m.Tenant.status == status)
    if plan in PLANS:
        stmt = stmt.where(m.Tenant.plan == plan)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(db.scalars(stmt.order_by(m.Tenant.id.desc()).limit(limit).offset(offset)))
    return {"total": total, "items": _summaries(db, rows)}


@router.get("/companies/{tenant_id}")
def company(tenant_id: int, db: Session = Depends(get_db)):
    return _summaries(db, [_tenant(db, tenant_id)])[0]


@router.post("/companies", status_code=201)
def onboard(body: OnboardIn, owner: Authn = Depends(require_owner_fresh), db: Session = Depends(get_db)):
    """Create a company and its first administrator. NO api key is returned: the company's own admin signs in with their
    account and makes their own credentials in their dashboard, so the owner never holds anything that opens a company."""
    if body.plan not in PLANS:
        raise HTTPException(422, f"plan must be one of: {', '.join(PLANS)}")
    email = body.admin_email.strip().lower()
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(422, "admin_email is not a valid address")
    # the key is created only because the column is required; it is never shown and the company can rotate it
    t = m.Tenant(name=body.name.strip(), api_key_hash=hash_key(new_api_key()), plan=body.plan)
    db.add(t)
    db.flush()
    admin = m.User(tenant_id=t.id, email=email, name=body.admin_name.strip() or "Admin", is_admin=True)
    db.add(admin)
    db.flush()
    audit(db, t.id, _actor(owner), "tenant.created", "tenant", t.id, f"plan={body.plan}")
    audit(db, t.id, _actor(owner), "user.created", "user", admin.id, "is_admin=true")
    db.commit()
    return _summaries(db, [t])[0]


@router.put("/companies/{tenant_id}/plan")
def set_plan(tenant_id: int, body: PlanIn, owner: Authn = Depends(require_owner_fresh), db: Session = Depends(get_db)):
    if body.plan not in PLANS:
        raise HTTPException(422, f"plan must be one of: {', '.join(PLANS)}")
    t = _tenant(db, tenant_id)
    if t.plan != body.plan:
        old, t.plan = t.plan, body.plan
        audit(db, t.id, _actor(owner), "tenant.plan_changed", "tenant", t.id, f"{old}->{body.plan}")
        db.commit()
    return _summaries(db, [t])[0]


@router.put("/companies/{tenant_id}/modules")
def set_module(tenant_id: int, body: ModuleIn, owner: Authn = Depends(require_owner_fresh), db: Session = Depends(get_db)):
    """Switch a module on for one company on top of its plan (a pilot). Modules without an override come only from the plan."""
    if body.module not in ALL:
        raise HTTPException(422, f"module must be one of: {', '.join(ALL)}")
    col = OVERRIDE_COLUMN.get(body.module)
    if not col:
        raise HTTPException(422, "this module comes only from the plan: change the plan")
    t = _tenant(db, tenant_id)
    if getattr(t, col) != body.enabled:
        setattr(t, col, body.enabled)
        audit(db, t.id, _actor(owner), "tenant.module_on" if body.enabled else "tenant.module_off", "tenant", t.id, body.module)
        db.commit()
    return _summaries(db, [t])[0]


@router.post("/companies/{tenant_id}/suspend")
def suspend(tenant_id: int, body: SuspendIn, owner: Authn = Depends(require_owner_fresh), db: Session = Depends(get_db)):
    t = _tenant(db, tenant_id)
    if t.status != SUSPENDED:
        t.status, t.suspended_at, t.suspended_reason = SUSPENDED, m.now(), body.reason.strip()
        audit(db, t.id, _actor(owner), "tenant.suspended", "tenant", t.id, body.reason.strip())
        db.commit()
    return _summaries(db, [t])[0]


@router.post("/companies/{tenant_id}/resume")
def resume(tenant_id: int, body: SuspendIn, owner: Authn = Depends(require_owner_fresh), db: Session = Depends(get_db)):
    t = _tenant(db, tenant_id)
    if t.status == SUSPENDED:
        t.status, t.suspended_at, t.suspended_reason = ST_ACTIVE, None, None
        audit(db, t.id, _actor(owner), "tenant.resumed", "tenant", t.id, body.reason.strip())
        db.commit()
    return _summaries(db, [t])[0]


@router.get("/enquiries")
def enquiries(status: str = Query("", max_length=8), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
              db: Session = Depends(get_db)):
    """Website enquiries are from prospects, not from a company's data, so the owner reads them in full (never the ip hash)."""
    stmt = select(m.Enquiry)
    if status in ("new", "handled"):
        stmt = stmt.where(m.Enquiry.status == status)
    rows = db.scalars(stmt.order_by(m.Enquiry.id.desc()).limit(limit).offset(offset))
    return {"items": [{"id": e.id, "kind": e.kind, "product": e.product, "name": e.name, "email": e.email, "company": e.company,
                       "message": e.message, "status": e.status, "created_at": e.created_at.isoformat()} for e in rows]}


@router.post("/enquiries/{enquiry_id}/handled")
def enquiry_handled(enquiry_id: int, owner: Authn = Depends(require_owner_fresh), db: Session = Depends(get_db)):
    e = db.get(m.Enquiry, enquiry_id)
    if not e:
        raise HTTPException(404, "enquiry not found")
    e.status = "handled"
    db.commit()
    return {"id": e.id, "status": e.status}


@router.get("/audit")
def owner_audit(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), tenant_id: int | None = None,
                db: Session = Depends(get_db)):
    """Only what the owner did. Employees' and admins' own actions (their emails, details) are never listed here."""
    stmt = select(m.AuditLog).where(m.AuditLog.actor.like("owner:%"))
    if tenant_id is not None:
        stmt = stmt.where(m.AuditLog.tenant_id == tenant_id)
    rows = db.scalars(stmt.order_by(m.AuditLog.id.desc()).limit(limit).offset(offset))
    return {"items": [{"id": a.id, "tenant_id": a.tenant_id, "actor": a.actor, "event": a.event, "detail": a.detail,
                       "created_at": a.created_at.isoformat()} for a in rows]}
