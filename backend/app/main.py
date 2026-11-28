from datetime import timedelta

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.classifier import classify
from app.db import Base, SessionLocal, engine
from app.integrations import FakeIdentityProvider, IdentityProvider, ProviderError
from app.security import hash_key, new_api_key

APPROVAL_TTL = timedelta(hours=24)

app = FastAPI(title="AI Managed IT")
_provider: IdentityProvider = FakeIdentityProvider()


def get_provider() -> IdentityProvider:
    return _provider


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def audit(db: Session, tenant_id, actor, event, entity, entity_id=None, detail=""):
    db.add(m.AuditLog(tenant_id=tenant_id, actor=actor, event=event, entity=entity,
                      entity_id=entity_id, detail=detail))


def current_tenant(x_api_key: str = Header(), db: Session = Depends(get_db)) -> m.Tenant:
    t = db.scalar(select(m.Tenant).where(m.Tenant.api_key_hash == hash_key(x_api_key)))
    if not t:
        raise HTTPException(401, "invalid api key")
    return t


def current_user(x_user_email: str = Header(), tenant: m.Tenant = Depends(current_tenant),
                 db: Session = Depends(get_db)) -> m.User:
    u = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id,
                                       m.User.email == x_user_email.lower()))
    if not u:
        raise HTTPException(403, "unknown user")
    return u


class TenantIn(BaseModel):
    name: str


class UserIn(BaseModel):
    email: str
    name: str
    manager_email: str | None = None


class TicketIn(BaseModel):
    text: str


class DecisionIn(BaseModel):
    approve: bool


@app.post("/admin/tenants", status_code=201)
def create_tenant(body: TenantIn, db: Session = Depends(get_db)):
    key = new_api_key()
    t = m.Tenant(name=body.name, api_key_hash=hash_key(key))
    db.add(t)
    db.flush()
    audit(db, t.id, "admin", "tenant.created", "tenant", t.id)
    db.commit()
    return {"id": t.id, "name": t.name, "api_key": key}  # shown once


@app.post("/users", status_code=201)
def create_user(body: UserIn, tenant: m.Tenant = Depends(current_tenant),
                db: Session = Depends(get_db)):
    manager_id = None
    if body.manager_email:
        mgr = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id,
                                             m.User.email == body.manager_email.lower()))
        if not mgr:
            raise HTTPException(404, "manager not found")
        manager_id = mgr.id
    u = m.User(tenant_id=tenant.id, email=body.email.lower(), name=body.name,
               manager_id=manager_id)
    db.add(u)
    db.flush()
    audit(db, tenant.id, "tenant", "user.created", "user", u.id)
    db.commit()
    return {"id": u.id, "email": u.email}


def _ticket_out(t: m.Ticket) -> dict:
    return {"id": t.id, "category": t.category, "status": t.status, "text": t.text}


@app.post("/tickets", status_code=201)
def create_ticket(body: TicketIn, user: m.User = Depends(current_user),
                  db: Session = Depends(get_db)):
    category = classify(body.text)
    t = m.Ticket(tenant_id=user.tenant_id, requester_id=user.id, text=body.text,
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
    elif category in ("access_request",):
        t.status = "escalated"
        audit(db, user.tenant_id, "system", "ticket.escalated", "ticket", t.id,
              "needs human review")
    else:
        t.status = "escalated" if category == "other" else "open"
    db.commit()
    return {**_ticket_out(t), **out}


@app.get("/tickets")
def list_tickets(user: m.User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(m.Ticket).where(m.Ticket.tenant_id == user.tenant_id)
                      .order_by(m.Ticket.id)).all()
    return [_ticket_out(t) for t in rows]


@app.post("/actions/{action_id}/decision")
def decide(action_id: int, body: DecisionIn, user: m.User = Depends(current_user),
           db: Session = Depends(get_db), provider: IdentityProvider = Depends(get_provider)):
    a = db.scalar(select(m.ActionRequest).where(m.ActionRequest.id == action_id,
                                                m.ActionRequest.tenant_id == user.tenant_id))
    if not a:
        raise HTTPException(404, "action not found")
    if user.id == a.requested_by_id or user.id == a.target_user_id:
        raise HTTPException(403, "self-approval is not allowed")
    if user.id != a.approver_id:
        raise HTTPException(403, "not the named approver")
    if a.status != "pending":
        raise HTTPException(409, f"action already {a.status}")
    ticket = db.get(m.Ticket, a.ticket_id)
    if m.now() > a.expires_at.replace(tzinfo=a.expires_at.tzinfo or m.now().tzinfo):
        a.status = "expired"
        ticket.status = "escalated"
        audit(db, a.tenant_id, "system", "action.expired", "action", a.id)
        db.commit()
        raise HTTPException(410, "approval expired")
    if not body.approve:
        a.status = "rejected"
        ticket.status = "escalated"
        audit(db, a.tenant_id, user.email, "action.rejected", "action", a.id)
        db.commit()
        return {"status": a.status}
    audit(db, a.tenant_id, user.email, "action.approved", "action", a.id)
    target = db.get(m.User, a.target_user_id)
    try:
        provider.send_reset_link(target.email)
        a.status, ticket.status = "done", "resolved"
        audit(db, a.tenant_id, "system", "action.executed", "action", a.id, "reset link sent")
    except ProviderError:
        a.status, ticket.status = "failed", "escalated"
        audit(db, a.tenant_id, "system", "action.failed", "action", a.id, "provider error")
    db.commit()
    return {"status": a.status}


def init_db_for_dev():  # tests / local quick start only; Phase 0 moves prod to Alembic
    Base.metadata.create_all(engine)
