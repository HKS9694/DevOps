"""Microsoft Teams: bot registration (admin) and the endpoints the Teams bot service uses.

A tenant uses one chat platform (Slack or Teams). Each customer brings its own bot registration; its
app secret is stored Fernet-encrypted and is never returned. Everything the bot sends is scoped to
the tenant that owns the `bot_key`, which is derived from our database, never from chat content.
"""
import re
import secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto, services
from app import models as m
from app.ai import TicketAI
from app.bot_api import ack_notification_for, notification_items, resolve_tenant_user
from app.deps import get_ai, get_db, get_provider_factory, require_admin_token, require_bot_token
from app.integrations import ProviderFactory
from app.services import audit
from app.teams_urls import clean_service_url
from app.tenant_status import REFUSAL, active_clause, is_active

_GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_CONV = re.compile(r"^[A-Za-z0-9:._@\-+=]{1,256}$")
_OBJ = re.compile(r"^[A-Za-z0-9\-]{1,64}$")

admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/teams",
                         dependencies=[Depends(require_admin_token)])
router = APIRouter(prefix="/bot/teams", dependencies=[Depends(require_bot_token)])


# ---------------------------------------------------------------- admin: register a customer's bot
class TeamsBotIn(BaseModel):
    aad_tenant_id: str
    app_id: str
    app_secret: str


def _bot_out(b: m.TeamsBot) -> dict:  # never includes the secret
    return {"bot_key": b.bot_key, "aad_tenant_id": b.aad_tenant_id, "app_id": b.app_id,
            "messaging_path": f"/teams/{b.bot_key}/messages"}


@admin_router.put("")
def register_bot(tenant_id: int, body: TeamsBotIn, db: Session = Depends(get_db)):
    if not db.get(m.Tenant, tenant_id):
        raise HTTPException(404, "tenant not found")
    if not _GUID.match(body.aad_tenant_id) or not _GUID.match(body.app_id):
        raise HTTPException(422, "aad_tenant_id and app_id must be GUIDs")
    if not body.app_secret or len(body.app_secret) > 512:
        raise HTTPException(422, "app_secret is required")
    if db.scalar(select(m.SlackWorkspace).where(m.SlackWorkspace.tenant_id == tenant_id)):
        raise HTTPException(409, "tenant already uses Slack; remove the Slack workspace first")
    try:
        enc = crypto.encrypt(body.app_secret)
    except crypto.CryptoError:
        raise HTTPException(503, "encryption not configured") from None
    bot = db.scalar(select(m.TeamsBot).where(m.TeamsBot.tenant_id == tenant_id))
    event = "teams_bot.updated"
    if bot:  # same bot_key: rotating the secret must not change the messaging URL
        bot.aad_tenant_id, bot.app_id, bot.app_secret_enc = body.aad_tenant_id.lower(), body.app_id.lower(), enc
    else:
        event = "teams_bot.registered"
        bot = m.TeamsBot(tenant_id=tenant_id, bot_key=secrets.token_urlsafe(24),
                         aad_tenant_id=body.aad_tenant_id.lower(), app_id=body.app_id.lower(),
                         app_secret_enc=enc)
        db.add(bot)
        db.flush()
    audit(db, tenant_id, "admin", event, "teams_bot", bot.id, f"app_id={bot.app_id}")
    db.commit()
    return _bot_out(bot)


@admin_router.get("")
def get_bot(tenant_id: int, db: Session = Depends(get_db)):
    bot = db.scalar(select(m.TeamsBot).where(m.TeamsBot.tenant_id == tenant_id))
    return {"configured": False} if not bot else {"configured": True, **_bot_out(bot)}


@admin_router.delete("")
def delete_bot(tenant_id: int, db: Session = Depends(get_db)):
    bot = db.scalar(select(m.TeamsBot).where(m.TeamsBot.tenant_id == tenant_id))
    if not bot:
        raise HTTPException(404, "teams bot not found")
    for c in db.scalars(select(m.TeamsConversation).where(m.TeamsConversation.tenant_id == tenant_id)):
        db.delete(c)
    audit(db, tenant_id, "admin", "teams_bot.deleted", "teams_bot", bot.id)
    db.delete(bot)
    db.commit()
    return {"deleted": True}


# ---------------------------------------------------------------- bot service endpoints
def _bot(db: Session, bot_key: str) -> m.TeamsBot:
    bot = db.scalar(select(m.TeamsBot).where(m.TeamsBot.bot_key == bot_key))
    if not bot:
        raise HTTPException(404, "bot not registered")
    if not is_active(db.get(m.Tenant, bot.tenant_id)):
        raise HTTPException(403, REFUSAL)
    return bot


@router.get("/bots/{bot_key}")
def bot_config(bot_key: str, db: Session = Depends(get_db)):
    """Everything the bot service needs to verify and answer this customer's chats. The app secret
    is returned encrypted: only a holder of the encryption key can read it."""
    b = _bot(db, bot_key)
    return {"aad_tenant_id": b.aad_tenant_id, "app_id": b.app_id, "app_secret_enc": b.app_secret_enc}


class ConversationIn(BaseModel):
    email: str
    aad_object_id: str
    conversation_id: str
    service_url: str


@router.put("/bots/{bot_key}/conversations")
def save_conversation(bot_key: str, body: ConversationIn, db: Session = Depends(get_db)):
    """Remember where to reach a user. Called by the bot after it verified an inbound activity."""
    b = _bot(db, bot_key)
    user = resolve_tenant_user(db, b.tenant_id, body.email, body.aad_object_id)
    url = clean_service_url(body.service_url)
    if url is None:
        audit(db, b.tenant_id, "bot", "teams.service_url_rejected", "user", user.id)
        db.commit()
        raise HTTPException(422, "service url not allowed")
    if not _CONV.match(body.conversation_id) or not _OBJ.match(body.aad_object_id):
        raise HTTPException(422, "invalid conversation reference")
    c = db.scalar(select(m.TeamsConversation).where(m.TeamsConversation.tenant_id == b.tenant_id,
                                                    m.TeamsConversation.user_id == user.id))
    if c and (c.conversation_id, c.service_url, c.aad_object_id) == (
            body.conversation_id, url, body.aad_object_id):
        return {"saved": False}
    if c:
        c.conversation_id, c.service_url, c.aad_object_id, c.updated_at = (
            body.conversation_id, url, body.aad_object_id, m.now())
    else:
        c = m.TeamsConversation(tenant_id=b.tenant_id, user_id=user.id,
                                aad_object_id=body.aad_object_id,
                                conversation_id=body.conversation_id, service_url=url)
        db.add(c)
        db.flush()
    audit(db, b.tenant_id, "bot", "teams.conversation_saved", "user", user.id)
    db.commit()
    return {"saved": True}


@router.get("/bots/{bot_key}/conversations")
def get_conversation(bot_key: str, email: str, db: Session = Depends(get_db)):
    b = _bot(db, bot_key)
    row = db.execute(select(m.TeamsConversation).join(
        m.User, m.User.id == m.TeamsConversation.user_id).where(
        m.TeamsConversation.tenant_id == b.tenant_id, m.User.email == email.lower())).scalar()
    if not row:
        raise HTTPException(404, "no conversation for this user")
    return {"conversation_id": row.conversation_id, "service_url": row.service_url}


class TeamsActor(BaseModel):
    bot_key: str
    email: str
    aad_object_id: str = ""


class TeamsTicketIn(TeamsActor):
    text: str


class TeamsDecisionIn(TeamsActor):
    approve: bool


@router.post("/tickets", status_code=201)
def teams_create_ticket(body: TeamsTicketIn, db: Session = Depends(get_db),
                        ai: TicketAI | None = Depends(get_ai)):
    b = _bot(db, body.bot_key)
    user = resolve_tenant_user(db, b.tenant_id, body.email, body.aad_object_id)
    return services.create_ticket(db, user, body.text, ai)


@router.post("/actions/{action_id}/decision")
def teams_decide(action_id: int, body: TeamsDecisionIn, db: Session = Depends(get_db),
                 provider_for: ProviderFactory = Depends(get_provider_factory)):
    b = _bot(db, body.bot_key)
    user = resolve_tenant_user(db, b.tenant_id, body.email, body.aad_object_id)
    return services.decide_action(db, user, action_id, body.approve, provider_for)


@router.get("/notifications")
def teams_notifications(limit: int = 50, db: Session = Depends(get_db)):
    """Pending notifications for tenants that use Teams (each item carries its bot_key)."""
    limit = max(1, min(limit, 100))
    rows = db.execute(
        select(m.Notification, m.TeamsBot.bot_key, m.User, m.Ticket)
        .join(m.TeamsBot, m.TeamsBot.tenant_id == m.Notification.tenant_id)
        .join(m.User, m.User.id == m.Notification.user_id)
        .join(m.Ticket, m.Ticket.id == m.Notification.ticket_id)
        .join(m.Tenant, m.Tenant.id == m.Notification.tenant_id)
        .where(m.Notification.status == "pending", active_clause())
        .order_by(m.Notification.id).limit(limit)).all()
    return notification_items(db, rows, "bot_key")


class TeamsAckIn(BaseModel):
    bot_key: str
    delivered: bool


@router.post("/notifications/{notification_id}/ack")
def teams_ack(notification_id: int, body: TeamsAckIn, db: Session = Depends(get_db)):
    b = _bot(db, body.bot_key)
    return ack_notification_for(db, b.tenant_id, notification_id, body.delivered)
