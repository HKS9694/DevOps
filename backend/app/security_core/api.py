"""The unified Product B API: findings from every module, status changes, the "Fix" button (which only ever creates an
approval request), the advisory risk score and its history, and scans. Tenant admin + at least one module on."""
import json

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.deps import get_db
from app.leaks import request_password_reset
from app.security_core import findings as F
from app.security_core import scoring
from app.security_core.plans import enabled_modules
from app.services import audit

router = APIRouter(prefix="/security")
SEV_RANK = case((m.SecurityFinding.severity == "critical", 0), (m.SecurityFinding.severity == "high", 1),
                (m.SecurityFinding.severity == "medium", 2), else_=3)


def security_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not enabled_modules(db.get(m.Tenant, user.tenant_id)):
        raise HTTPException(403, "no security module is enabled for this company")
    return user


def _modules(db: Session, user: m.User) -> list[str]:
    """Enabled modules that produce findings (the readiness module has its own page and no findings)."""
    return [mod for mod in enabled_modules(db.get(m.Tenant, user.tenant_id)) if mod in F.MODULES]


def _out(f: m.SecurityFinding) -> dict:
    return {"id": f.id, "module": f.module, "severity": f.severity, "title": f.title, "why": f.why, "fix": f.fix, "status": f.status,
            "can_fix": f.fix_action is not None and f.status in F.ACTIVE, "first_seen": f.first_seen.isoformat(), "last_seen": f.last_seen.isoformat()}


@router.get("/findings")
def list_findings(response: Response, module: str | None = None, severity: str | None = None, status: str = "active",
                  limit: int = 50, offset: int = 0, user: m.User = Depends(security_admin), db: Session = Depends(get_db)):
    if module not in (None, *F.MODULES) or severity not in (None, *F.SEVERITIES) or status not in ("active", *F.STATUSES):
        raise HTTPException(422, "unknown filter")
    if not (1 <= limit <= 200) or offset < 0:
        raise HTTPException(422, "invalid paging")
    where = [m.SecurityFinding.tenant_id == user.tenant_id, m.SecurityFinding.module.in_(_modules(db, user))]
    if module:
        where.append(m.SecurityFinding.module == module)
    if severity:
        where.append(m.SecurityFinding.severity == severity)
    where.append(m.SecurityFinding.status.in_(F.ACTIVE) if status == "active" else m.SecurityFinding.status == status)
    total = db.scalar(select(func.count()).select_from(m.SecurityFinding).where(*where)) or 0
    rows = db.scalars(select(m.SecurityFinding).where(*where).order_by(SEV_RANK, m.SecurityFinding.id.desc()).limit(limit).offset(offset)).all()
    response.headers["X-Total-Count"] = str(total)
    return [_out(f) for f in rows]


class StatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str


def _mine(db: Session, user: m.User, finding_id: int) -> m.SecurityFinding:
    f = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.id == finding_id, m.SecurityFinding.tenant_id == user.tenant_id,
                                                  m.SecurityFinding.module.in_(_modules(db, user))))
    if f is None:
        raise HTTPException(404, "finding not found")
    return f


@router.post("/findings/{finding_id}/status")
def change_status(finding_id: int, body: StatusIn, user: m.User = Depends(security_admin), db: Session = Depends(get_db)):
    _mine(db, user, finding_id)
    try:
        f = F.set_status(db, user.tenant_id, finding_id, body.status, user.email)
    except F.FindingError as e:
        raise HTTPException(422 if e.kind == "bad_status" else 404, "status must be open, acknowledged, fixed or ignored") from None
    db.commit()
    return _out(f)


@router.post("/findings/{finding_id}/fix", status_code=201)
def request_fix(finding_id: int, user: m.User = Depends(security_admin), db: Session = Depends(get_db)):
    """Never changes anything itself: it asks the employee's manager to approve the fix, through the normal approval flow."""
    f = _mine(db, user, finding_id)
    if f.fix_action != "password_reset" or f.status not in F.ACTIVE or f.source_table != "exposures" or f.source_id is None:
        raise HTTPException(409, "there is no automatic fix for this finding; follow the steps shown")
    exposure = db.scalar(select(m.Exposure).where(m.Exposure.id == f.source_id, m.Exposure.tenant_id == user.tenant_id))
    target = db.scalar(select(m.User).where(m.User.id == exposure.user_id, m.User.tenant_id == user.tenant_id)) if exposure and exposure.user_id else None
    if target is None:
        raise HTTPException(409, "this address is not a user of your company")
    pending = db.scalar(select(m.ActionRequest).where(m.ActionRequest.tenant_id == user.tenant_id, m.ActionRequest.target_user_id == target.id,
                                                      m.ActionRequest.action_type == "password_reset", m.ActionRequest.status == "pending"))
    if pending is not None:
        raise HTTPException(409, "a password reset for this person is already waiting for approval")
    tenant = db.get(m.Tenant, user.tenant_id)
    ticket = m.Ticket(tenant_id=user.tenant_id, requester_id=target.id, category="security_alert", status="escalated", classifier="rules",
                      text=f"Security: a password reset for {target.name} was requested by {user.name or user.email} because their address appears in the {exposure.breach_name} breach.")
    db.add(ticket)
    db.flush()
    audit(db, user.tenant_id, user.email, "ticket.created", "ticket", ticket.id, "security_alert")
    action = request_password_reset(db, tenant, target, ticket)
    if action is None:
        db.rollback()
        raise HTTPException(409, "this person has no manager to approve a reset; ask an IT administrator to handle it")
    audit(db, user.tenant_id, user.email, "security.fix_requested", "security_finding", f.id, f"{f.module} password_reset action {action.id}")
    db.commit()
    return {"ticket_id": ticket.id, "action_id": action.id, "status": "waiting_approval"}


@router.get("/risk")
def risk(user: m.User = Depends(security_admin), db: Session = Depends(get_db)):
    s = scoring.compute(db, user.tenant_id)
    mods = _modules(db, user)
    return {"score": s.score, "breakdown": {k: v for k, v in s.breakdown.items() if k in mods}, "formula": scoring.FORMULA,
            "note": "Advisory risk score from automated checks. Not a certification or a guarantee.", "modules": mods}


@router.get("/risk/history")
def risk_history(limit: int = 90, user: m.User = Depends(security_admin), db: Session = Depends(get_db)):
    if not (1 <= limit <= 365):
        raise HTTPException(422, "invalid limit")
    rows = db.scalars(select(m.RiskScore).where(m.RiskScore.tenant_id == user.tenant_id).order_by(m.RiskScore.id.desc()).limit(limit)).all()
    return [{"score": r.score, "computed_at": r.computed_at.isoformat(), "breakdown": json.loads(r.breakdown)} for r in reversed(rows)]


@router.get("/scans")
def scans(module: str | None = None, limit: int = 30, user: m.User = Depends(security_admin), db: Session = Depends(get_db)):
    if module not in (None, *F.MODULES) or not (1 <= limit <= 200):
        raise HTTPException(422, "unknown filter")
    q = select(m.SecurityScan).where(m.SecurityScan.tenant_id == user.tenant_id, m.SecurityScan.module.in_(_modules(db, user)))
    if module:
        q = q.where(m.SecurityScan.module == module)
    return [{"id": s.id, "module": s.module, "status": s.status, "reason": s.reason, "findings_new": s.findings_new, "findings_open": s.findings_open,
             "started_at": s.started_at.isoformat(), "finished_at": s.finished_at.isoformat() if s.finished_at else None}
            for s in db.scalars(q.order_by(m.SecurityScan.id.desc()).limit(limit))]
