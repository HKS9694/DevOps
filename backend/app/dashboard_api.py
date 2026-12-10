"""Read endpoints for the web dashboard. Every query filters by the caller's tenant.

Client users see their own tickets (tenant admins see the whole tenant). Assigned staff, selected
with X-Tenant-Id, can read and resolve but never approve, create tickets or change credentials.
"""
import json
from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import models as m
from app.auth import Actor, current_actor, current_user
from app.classifier import CATEGORIES
from app.deps import get_db
from app.qa import as_utc
from app.services import audit

router = APIRouter()

STATUSES = ("open", "waiting_approval", "resolved", "escalated")
CATEGORY_FILTERS = (*CATEGORIES, "account_admin", "security_alert")


def iso(dt: datetime | None) -> str | None:
    return as_utc(dt).isoformat() if dt else None


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("/tickets")
def list_tickets(response: Response, status: str | None = None, category: str | None = None,
                 q: str | None = None, limit: int = 25, offset: int = 0, order: str = "asc",
                 actor: Actor = Depends(current_actor), db: Session = Depends(get_db)):
    """Tenant admins and staff see the tenant's tickets; other users only their own."""
    if status and status not in STATUSES:
        raise HTTPException(422, "unknown status")
    if category and category not in CATEGORY_FILTERS:
        raise HTTPException(422, "unknown category")
    if order not in ("asc", "desc") or not (1 <= limit <= 100) or offset < 0:
        raise HTTPException(422, "invalid paging")
    if q and len(q) > 100:
        raise HTTPException(422, "search text too long")
    where = [m.Ticket.tenant_id == actor.tenant_id]
    if not actor.is_admin:
        where.append(m.Ticket.requester_id == actor.id)
    if status:
        where.append(m.Ticket.status == status)
    if category:
        where.append(m.Ticket.category == category)
    if q and q.strip():
        where.append(m.Ticket.text.ilike(f"%{_escape_like(q.strip())}%", escape="\\"))
    total = db.scalar(select(func.count()).select_from(m.Ticket).where(*where)) or 0
    order_by = m.Ticket.id.desc() if order == "desc" else m.Ticket.id
    rows = db.execute(select(m.Ticket, m.User.name).join(
        m.User, m.User.id == m.Ticket.requester_id).where(*where).order_by(order_by)
        .limit(limit).offset(offset)).all()
    response.headers["X-Total-Count"] = str(total)
    out = []
    for t, requester in rows:
        row = {"id": t.id, "category": t.category, "status": t.status, "text": t.text,
               "created_at": iso(t.created_at), "resolved_at": iso(t.resolved_at)}
        if actor.is_admin:
            row["requester_name"] = requester
        out.append(row)
    return out


@router.get("/tickets/{ticket_id}")
def ticket_detail(ticket_id: int, actor: Actor = Depends(current_actor),
                  db: Session = Depends(get_db)):
    where = [m.Ticket.id == ticket_id, m.Ticket.tenant_id == actor.tenant_id]
    if not actor.is_admin:
        where.append(m.Ticket.requester_id == actor.id)   # employees: their own tickets only
    t = db.scalar(select(m.Ticket).where(*where))
    if not t:
        raise HTTPException(404, "ticket not found")
    requester = db.get(m.User, t.requester_id)
    actions = db.scalars(select(m.ActionRequest).where(
        m.ActionRequest.ticket_id == t.id, m.ActionRequest.tenant_id == actor.tenant_id)
        .order_by(m.ActionRequest.id)).all()
    out = {"id": t.id, "category": t.category, "status": t.status, "text": t.text,
           "created_at": iso(t.created_at), "resolved_at": iso(t.resolved_at),
           "requester_name": requester.name if actor.is_admin else None,
           "approvals": [_approval(db, a) for a in actions]}
    if not actor.is_admin:
        return out
    # Staff-only material: internal notes, AI text and the audit trail.
    if actor.kind == "staff":
        audit(db, actor.tenant_id, actor.email, "staff.viewed_ticket", "ticket", t.id)
        db.commit()
    action_ids = [a.id for a in actions]
    trail = db.scalars(select(m.AuditLog).where(
        m.AuditLog.tenant_id == actor.tenant_id,
        or_(((m.AuditLog.entity == "ticket") & (m.AuditLog.entity_id == t.id)),
            ((m.AuditLog.entity == "action") & (m.AuditLog.entity_id.in_(action_ids or [-1])))))
        .order_by(m.AuditLog.id)).all()
    qa = db.scalar(select(m.TicketQA).where(m.TicketQA.ticket_id == t.id,
                                            m.TicketQA.tenant_id == actor.tenant_id))
    out |= {
        "requester_email": requester.email,
        "classifier": t.classifier, "classifier_confidence": t.classifier_confidence,
        "ai_summary": t.ai_summary, "ai_suggested_reply": t.ai_suggested_reply,
        "resolution_note": t.resolution_note,
        "audit": [{"at": iso(a.created_at), "actor": a.actor, "event": a.event,
                   "detail": a.detail} for a in trail],
        "qa": None if not qa else {
            "composite": qa.composite, "response_score": qa.response_score,
            "response_seconds": qa.response_seconds, "correctness": qa.correctness,
            "tone_score": qa.tone_score, "method": qa.method, "rationale": qa.rationale},
    }
    return out


def _approval(db: Session, a: m.ActionRequest) -> dict:
    params = json.loads(a.params) if a.params else {}
    return {"id": a.id, "action_type": a.action_type, "status": a.status,
            "reason": params.get("reason"), "revoke_sessions": bool(params.get("revoke_sessions")),
            "approver_name": db.get(m.User, a.approver_id).name,
            "target_name": db.get(m.User, a.target_user_id).name,
            "group_name": params.get("group_name"), "key_label": params.get("key_label"), "key_name": params.get("key_name"), "resource_name": params.get("resource_name"),
            "agent_name": params.get("agent_name"), "tool": params.get("tool"), "risk": params.get("risk"), "summary": params.get("summary"),
            "expires_at": iso(a.expires_at)}


@router.get("/actions/pending")
def pending_approvals(user: m.User = Depends(current_user), db: Session = Depends(get_db)):
    """Requests waiting for *my* decision (I am the named approver), soonest expiry first."""
    now = m.now()
    rows = db.scalars(select(m.ActionRequest).where(
        m.ActionRequest.tenant_id == user.tenant_id, m.ActionRequest.approver_id == user.id,
        m.ActionRequest.status == "pending").order_by(m.ActionRequest.expires_at)).all()
    out = []
    for a in rows:
        if as_utc(a.expires_at) <= now:
            continue                                  # expired: can no longer be decided
        ticket = db.get(m.Ticket, a.ticket_id) if a.ticket_id else None
        out.append(_approval(db, a) | {
            "ticket_id": a.ticket_id, "requester_name": db.get(m.User, a.requested_by_id).name,
            "created_at": iso(a.created_at), "ticket_text": ticket.text if ticket else (a.summary or "")})
    return out


@router.get("/tenant/settings")
def tenant_settings(actor: Actor = Depends(current_actor), db: Session = Depends(get_db),
                    x_tenant_id: str | None = Header(default=None)):
    """What is connected for this tenant. Names and flags only, never credentials."""
    if not actor.is_admin:
        raise HTTPException(403, "tenant admin required")
    tenant = db.get(m.Tenant, actor.tenant_id)
    providers = db.scalars(select(m.IdentityIntegration.provider).where(
        m.IdentityIntegration.tenant_id == tenant.id)).all()
    slack = db.scalar(select(func.count()).select_from(m.SlackWorkspace).where(
        m.SlackWorkspace.tenant_id == tenant.id)) or 0
    return {"tenant": {"id": tenant.id, "name": tenant.name},
            "integrations": [{"provider": p, "connected": True} for p in providers],
            "slack_connected": slack > 0, "ai_enabled": tenant.ai_enabled,
            "can_rotate_key": actor.kind == "user"}
