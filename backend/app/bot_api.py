"""Endpoints used only by the chat bots (Slack now, Teams later).

Authenticated by a service token (BOT_SERVICE_TOKEN). The tenant is always derived from the
workspace mapping in our database, never from anything the bot or a chat user claims. The acting
user's email must come from the chat platform's verified identity (e.g. Slack users.info).
"""
import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app import services
from app.ai import TicketAI
from app.deps import get_ai, get_db, get_provider_factory, require_bot_token
from app.integrations import ProviderFactory
from app.services import ServiceError, audit

router = APIRouter(prefix="/bot", dependencies=[Depends(require_bot_token)])

MAX_DELIVERY_ATTEMPTS = 5


class Actor(BaseModel):
    team_id: str
    email: str
    slack_user_id: str = ""


class BotTicketIn(Actor):
    text: str


class BotDecisionIn(Actor):
    approve: bool


class AckIn(BaseModel):
    team_id: str
    delivered: bool


def _workspace(db: Session, team_id: str) -> m.SlackWorkspace:
    ws = db.scalar(select(m.SlackWorkspace).where(m.SlackWorkspace.team_id == team_id))
    if not ws:
        raise HTTPException(404, "workspace not registered")
    return ws


def _resolve_user(db: Session, who: Actor) -> m.User:
    ws = _workspace(db, who.team_id)
    user = db.scalar(select(m.User).where(m.User.tenant_id == ws.tenant_id,
                                          m.User.email == who.email.lower()))
    if not user:
        audit(db, ws.tenant_id, "bot", "bot.unknown_user", "user", None,
              f"slack_user_id={who.slack_user_id[:32]}")
        db.commit()
        raise ServiceError(403, "unknown user")
    return user


@router.get("/workspaces/{team_id}")
def get_workspace(team_id: str, db: Session = Depends(get_db)):
    ws = _workspace(db, team_id)
    return {"team_id": ws.team_id, "bot_token_enc": ws.bot_token_enc}


@router.post("/tickets", status_code=201)
def bot_create_ticket(body: BotTicketIn, db: Session = Depends(get_db),
                      ai: TicketAI | None = Depends(get_ai)):
    user = _resolve_user(db, body)
    return services.create_ticket(db, user, body.text, ai)


@router.post("/actions/{action_id}/decision")
def bot_decide(action_id: int, body: BotDecisionIn, db: Session = Depends(get_db),
               provider_for: ProviderFactory = Depends(get_provider_factory)):
    user = _resolve_user(db, body)
    return services.decide_action(db, user, action_id, body.approve, provider_for)


@router.get("/notifications")
def pending_notifications(limit: int = 50, db: Session = Depends(get_db)):
    """Pending notifications for tenants that have a Slack workspace."""
    limit = max(1, min(limit, 100))
    rows = db.execute(
        select(m.Notification, m.SlackWorkspace.team_id, m.User, m.Ticket)
        .join(m.SlackWorkspace, m.SlackWorkspace.tenant_id == m.Notification.tenant_id)
        .join(m.User, m.User.id == m.Notification.user_id)
        .join(m.Ticket, m.Ticket.id == m.Notification.ticket_id)
        .where(m.Notification.status == "pending")
        .order_by(m.Notification.id).limit(limit)).all()
    out = []
    for n, team_id, user, ticket in rows:
        item = {"id": n.id, "team_id": team_id, "event": n.event, "recipient_email": user.email,
                "ticket_id": ticket.id, "ticket_status": ticket.status,
                "ticket_text": ticket.text, "action_id": n.action_id}
        item["detail"] = n.detail
        if n.event == "approval_requested":
            requester = db.get(m.User, ticket.requester_id)
            item["requester_name"] = requester.name
        if n.action_id:
            a = db.get(m.ActionRequest, n.action_id)
            item["action_type"] = a.action_type
            item["target_name"] = db.get(m.User, a.target_user_id).name
            item["group_name"] = json.loads(a.params).get("group_name") if a.params else None
        out.append(item)
    return out


@router.post("/notifications/{notification_id}/ack")
def ack_notification(notification_id: int, body: AckIn, db: Session = Depends(get_db)):
    ws = _workspace(db, body.team_id)
    n = db.scalar(select(m.Notification).where(m.Notification.id == notification_id,
                                               m.Notification.tenant_id == ws.tenant_id))
    if not n:
        raise HTTPException(404, "notification not found")
    if n.status != "pending":
        return {"status": n.status}
    if body.delivered:
        n.status, n.delivered_at = "delivered", m.now()
        audit(db, n.tenant_id, "bot", "notification.delivered", "notification", n.id, n.event)
    else:
        n.attempts += 1
        if n.attempts >= MAX_DELIVERY_ATTEMPTS:
            n.status = "failed"
            audit(db, n.tenant_id, "bot", "notification.failed", "notification", n.id, n.event)
    db.commit()
    return {"status": n.status}
