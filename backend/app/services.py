"""Business logic shared by every front door (REST API, Slack bot, later Teams).

Services take an already-authenticated User/Session, never an HTTP request. They commit
their own transaction (state change + audit row together) and raise ServiceError for
expected failures, which the API layer maps to HTTP responses.
"""
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.classifier import classify
from app.integrations import ProviderError, ProviderFactory

APPROVAL_TTL = timedelta(hours=24)


class ServiceError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def audit(db: Session, tenant_id, actor, event, entity, entity_id=None, detail=""):
    db.add(m.AuditLog(tenant_id=tenant_id, actor=actor, event=event, entity=entity,
                      entity_id=entity_id, detail=detail))


def notify(db: Session, tenant_id: int, user_id: int, ticket_id: int, event: str,
           action_id: int | None = None) -> None:
    """Queue a bot notification (outbox). Same transaction as the state change."""
    db.add(m.Notification(tenant_id=tenant_id, user_id=user_id, ticket_id=ticket_id,
                          action_id=action_id, event=event))


def ticket_out(t: m.Ticket) -> dict:
    return {"id": t.id, "category": t.category, "status": t.status, "text": t.text}


def create_ticket(db: Session, user: m.User, text: str) -> dict:
    category = classify(text)
    t = m.Ticket(tenant_id=user.tenant_id, requester_id=user.id, text=text,
                 category=category, status="open")
    db.add(t)
    db.flush()
    audit(db, user.tenant_id, user.email, "ticket.created", "ticket", t.id, category)
    out = {"approval_action_id": None}
    if category == "password_reset":
        if user.manager_id is None:
            t.status = "escalated"
            audit(db, user.tenant_id, "system", "ticket.escalated", "ticket", t.id,
                  "no approver available")
        else:
            a = m.ActionRequest(
                tenant_id=user.tenant_id, ticket_id=t.id, action_type="password_reset",
                target_user_id=user.id, requested_by_id=user.id, approver_id=user.manager_id,
                status="pending", expires_at=m.now() + APPROVAL_TTL)
            db.add(a)
            db.flush()
            t.status = "waiting_approval"
            out["approval_action_id"] = a.id
            audit(db, user.tenant_id, "system", "action.requested", "action", a.id,
                  f"approver_id={a.approver_id}")
            notify(db, user.tenant_id, a.approver_id, t.id, "approval_requested", a.id)
    elif category == "access_request":
        t.status = "escalated"
        audit(db, user.tenant_id, "system", "ticket.escalated", "ticket", t.id,
              "needs human review")
    else:
        t.status = "escalated" if category == "other" else "open"
    db.commit()
    return {**ticket_out(t), **out}


def list_tickets(db: Session, user: m.User) -> list[dict]:
    rows = db.scalars(select(m.Ticket).where(m.Ticket.tenant_id == user.tenant_id)
                      .order_by(m.Ticket.id)).all()
    return [ticket_out(t) for t in rows]


def decide_action(db: Session, user: m.User, action_id: int, approve: bool,
                  provider_for: ProviderFactory) -> dict:
    a = db.scalar(select(m.ActionRequest).where(m.ActionRequest.id == action_id,
                                                m.ActionRequest.tenant_id == user.tenant_id))
    if not a:
        raise ServiceError(404, "action not found")
    if user.id == a.requested_by_id or user.id == a.target_user_id:
        raise ServiceError(403, "self-approval is not allowed")
    if user.id != a.approver_id:
        raise ServiceError(403, "not the named approver")
    if a.status != "pending":
        raise ServiceError(409, f"action already {a.status}")
    ticket = db.get(m.Ticket, a.ticket_id)
    if m.now() > a.expires_at.replace(tzinfo=a.expires_at.tzinfo or m.now().tzinfo):
        a.status = "expired"
        ticket.status = "escalated"
        audit(db, a.tenant_id, "system", "action.expired", "action", a.id)
        notify(db, a.tenant_id, ticket.requester_id, ticket.id, "escalated", a.id)
        db.commit()
        raise ServiceError(410, "approval expired")
    if not approve:
        a.status = "rejected"
        ticket.status = "escalated"
        audit(db, a.tenant_id, user.email, "action.rejected", "action", a.id)
        notify(db, a.tenant_id, ticket.requester_id, ticket.id, "escalated", a.id)
        db.commit()
        return {"status": a.status}
    audit(db, a.tenant_id, user.email, "action.approved", "action", a.id)
    target = db.get(m.User, a.target_user_id)
    try:
        provider = provider_for(db, a.tenant_id)
        provider.begin_password_reset(target.email)
        a.status, ticket.status = "done", "resolved"
        audit(db, a.tenant_id, "system", "action.executed", "action", a.id, "reset link sent")
        notify(db, a.tenant_id, ticket.requester_id, ticket.id, "resolved", a.id)
    except ProviderError as e:
        a.status, ticket.status = "failed", "escalated"
        audit(db, a.tenant_id, "system", "action.failed", "action", a.id,
              f"provider error: {str(e)[:100]}")
        notify(db, a.tenant_id, ticket.requester_id, ticket.id, "escalated", a.id)
    db.commit()
    return {"status": a.status}
