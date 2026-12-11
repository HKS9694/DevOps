"""Business logic shared by the REST API. Services take an already-authenticated User, never an HTTP request. They commit their own
transaction (state change + audit row together) and raise ServiceError for expected failures, which the API layer maps to HTTP responses.

The approval flow (decide_action) serves EsySecure Watch: leaked-password reset, key disable, test restore and AI-agent actions.
EsyIT Manage, the helpdesk, lives in its own repository."""
import json
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.integrations import ProviderError, ProviderFactory
from app.security_core import messages

APPROVAL_TTL = timedelta(hours=24)


class ServiceError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def audit(db: Session, tenant_id, actor, event, entity, entity_id=None, detail=""):
    db.add(m.AuditLog(tenant_id=tenant_id, actor=actor, event=event, entity=entity,
                      entity_id=entity_id, detail=detail))


def _execute(provider, a: m.ActionRequest, target: m.User) -> str | None:
    """Runs an approved action that calls the identity provider. Returns optional non-secret detail for the requester."""
    params = json.loads(a.params) if a.params else {}
    if a.action_type == "password_reset":
        url = provider.begin_password_reset(target.email).url
        if params.get("revoke_sessions"):   # only set by the leaked-password flow, on tenant opt-in
            provider.revoke_sessions(target.email)
        return url
    raise ProviderError("unsupported_action")      # an unknown type must never "succeed"


def decide_action(db: Session, user: m.User, action_id: int, approve: bool, provider_for: ProviderFactory) -> dict:
    a = db.scalar(select(m.ActionRequest).where(m.ActionRequest.id == action_id, m.ActionRequest.tenant_id == user.tenant_id))
    if not a:
        raise ServiceError(404, "action not found")
    if user.id == a.requested_by_id or user.id == a.target_user_id:
        raise ServiceError(403, "self-approval is not allowed")
    if user.id != a.approver_id:
        raise ServiceError(403, "not the named approver")
    if a.status != "pending":
        raise ServiceError(409, f"action already {a.status}")
    follow_up = None

    def tell(event: str, detail: str | None = None) -> None:
        messages.queue(db, a.tenant_id, a.requested_by_id, event, detail or "", a)

    if m.now() > a.expires_at.replace(tzinfo=a.expires_at.tzinfo or m.now().tzinfo):
        a.status = "expired"
        audit(db, a.tenant_id, "system", "action.expired", "action", a.id)
        tell("escalated")
        db.commit()
        raise ServiceError(410, "approval expired")
    if not approve:
        a.status = "rejected"
        audit(db, a.tenant_id, user.email, "action.rejected", "action", a.id)
        tell("escalated")
        db.commit()
        return {"status": a.status}
    audit(db, a.tenant_id, user.email, "action.approved", "action", a.id)
    target = db.get(m.User, a.target_user_id)
    try:
        if a.action_type == "restore_test":      # Backup Restore Verifier: approval only schedules the run, after this decision is committed
            from app.backups.restore import approve_restore
            detail, follow_up = approve_restore(db, a)
        elif a.action_type == "agent_action":    # AI Agent Firewall: the approval is recorded; the agent collects it once
            from app.agents.service import approve_agent_action
            detail = approve_agent_action(db, a)
        elif a.action_type == "disable_key":     # API Key Watch: records the decision and returns steps; calls no provider
            from app.keys.service import approve_disable
            detail = approve_disable(db, a)
        else:
            detail = _execute(provider_for(db, a.tenant_id), a, target)
        a.status = "done"
        audit(db, a.tenant_id, "system", "action.executed", "action", a.id, a.action_type)
        tell("resolved", detail)
    except ProviderError as e:
        a.status = "failed"
        audit(db, a.tenant_id, "system", "action.failed", "action", a.id, f"provider error: {str(e)[:100]}")
        tell("escalated")
    db.commit()
    if follow_up is not None and a.status == "done":
        follow_up()                                   # only after the decision is safely stored
    return {"status": a.status}
