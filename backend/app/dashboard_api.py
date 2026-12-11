"""Read endpoints for the web dashboard (approvals waiting for me, what is connected). Every query filters by the caller's tenant."""
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.auth import Actor, current_actor, current_user
from app.deps import get_db

router = APIRouter()


def as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return as_utc(dt).isoformat() if dt else None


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
        out.append(_approval(db, a) | {
            "ticket_id": None, "requester_name": db.get(m.User, a.requested_by_id).name,
            "created_at": iso(a.created_at), "ticket_text": a.summary or ""})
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
    return {"tenant": {"id": tenant.id, "name": tenant.name},
            "integrations": [{"provider": p, "connected": True} for p in providers],
            "can_rotate_key": actor.kind == "user"}
