"""Business logic shared by every front door (REST API, Slack bot, later Teams).

Services take an already-authenticated User/Session, never an HTTP request. They commit
their own transaction (state change + audit row together) and raise ServiceError for
expected failures, which the API layer maps to HTTP responses.
"""
import json
import re
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.ai import TicketAI
from app.classifier import classify
from app.integrations import ProviderError, ProviderFactory
from app.redaction import redact_secrets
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


def notify(db: Session, tenant_id: int, user_id: int, ticket_id: int, event: str,
           action_id: int | None = None, detail: str | None = None) -> None:
    """Queue a bot notification (outbox). Same transaction as the state change.
    `detail` is short non-secret text (e.g. the SSPR portal URL)."""
    db.add(m.Notification(tenant_id=tenant_id, user_id=user_id, ticket_id=ticket_id,
                          action_id=action_id, event=event, detail=detail))


GROUP_ACTIONS = ("add_to_group", "remove_from_group")
ACCOUNT_ACTIONS = ("disable_account", "enable_account")
ADMIN_ACTIONS = GROUP_ACTIONS + ACCOUNT_ACTIONS  # created via POST /actions by a tenant admin
# Coarse input filter only; each provider validates its own group-reference format strictly.
_GROUP_REF = re.compile(r"^[A-Za-z0-9._@+\-]{1,256}$")


def provider_service_error(e: ProviderError) -> ServiceError:
    """Maps a provider failure to an HTTP-ish error; only safe reason codes are exposed."""
    reason = str(e)[:100]
    if reason == "no_integration":
        return ServiceError(409, "no identity integration configured for this tenant")
    if reason in ("user_not_found", "group_not_found"):
        return ServiceError(404, reason)
    if reason.startswith("invalid_"):
        return ServiceError(422, reason)
    return ServiceError(502, f"identity provider error: {reason}")


def _tell_requester(db: Session, a: m.ActionRequest, ticket: m.Ticket | None, event: str, detail: str | None = None) -> None:
    """Tell the person who asked how it went. A helpdesk ticket goes through the chat bots; an approval raised by EsySecure Watch has no ticket and goes by email."""
    if ticket is not None:
        notify(db, a.tenant_id, ticket.requester_id, ticket.id, event, a.id, detail)
    else:
        messages.queue(db, a.tenant_id, a.requested_by_id, event, detail or "", a)


def _execute(provider, a: m.ActionRequest, target: m.User) -> str | None:
    """Runs an approved action. Returns optional non-secret detail for the requester."""
    params = json.loads(a.params) if a.params else {}
    if a.action_type == "password_reset":
        url = provider.begin_password_reset(target.email).url
        if params.get("revoke_sessions"):   # only set by the leaked-password flow, on tenant opt-in
            provider.revoke_sessions(target.email)
        return url
    if a.action_type == "add_to_group":
        provider.add_user_to_group(target.email, params["group_id"])
    elif a.action_type == "remove_from_group":
        provider.remove_user_from_group(target.email, params["group_id"])
    elif a.action_type == "disable_account":
        provider.disable_user(target.email)
    elif a.action_type == "enable_account":
        provider.enable_user(target.email)
    else:  # unknown type must never "succeed"
        raise ProviderError("unsupported_action")
    return None


def ticket_out(t: m.Ticket) -> dict:
    return {"id": t.id, "category": t.category, "status": t.status, "text": t.text}


def create_ticket(db: Session, user: m.User, text: str, ai: TicketAI | None = None) -> dict:
    clean = redact_secrets(text)  # never store or classify secrets (rule 3)
    category = classify(clean)    # rule-based: the fallback, and the default when AI is off
    res = ai.classify(db, db.get(m.Tenant, user.tenant_id), clean) if ai else None
    used_ai = bool(res and res.used)
    if used_ai:
        category = res.category   # a label only: target/approver/action never come from the model
    t = m.Ticket(tenant_id=user.tenant_id, requester_id=user.id, text=clean, category=category,
                 status="open", classifier="llm" if used_ai else "rules",
                 classifier_confidence=res.confidence if res else None,
                 ai_summary=res.summary if used_ai else None,
                 ai_suggested_reply=res.reply if used_ai else None)
    db.add(t)
    db.flush()
    if res and res.usage:
        res.usage.ticket_id = t.id
    detail = f"{category} classifier={t.classifier}"
    if res and not used_ai and res.reason != "tenant_opt_out":  # opt-out is routine, not noteworthy
        detail += f" fallback={res.reason}"
    audit(db, user.tenant_id, user.email, "ticket.created", "ticket", t.id, detail)
    if clean != text:  # signal only; the content is never recorded
        audit(db, user.tenant_id, "system", "ticket.secret_redacted", "ticket", t.id)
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
    follow_up = None
    ticket = db.get(m.Ticket, a.ticket_id) if a.ticket_id else None
    if m.now() > a.expires_at.replace(tzinfo=a.expires_at.tzinfo or m.now().tzinfo):
        a.status = "expired"
        if ticket:
            ticket.status = "escalated"
        audit(db, a.tenant_id, "system", "action.expired", "action", a.id)
        _tell_requester(db, a, ticket, "escalated")
        db.commit()
        raise ServiceError(410, "approval expired")
    if not approve:
        a.status = "rejected"
        if ticket:
            ticket.status = "escalated"
        audit(db, a.tenant_id, user.email, "action.rejected", "action", a.id)
        _tell_requester(db, a, ticket, "escalated")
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
        elif a.action_type == "disable_key":       # API Key Watch: records the decision and returns steps; calls no provider
            from app.keys.service import approve_disable
            detail = approve_disable(db, a)
        else:
            provider = provider_for(db, a.tenant_id)
            detail = _execute(provider, a, target)
        a.status = "done"
        if ticket:
            ticket.status, ticket.resolved_at = "resolved", m.now()
            if a.action_type == "restore_test":      # approved, but the test itself still has to run
                ticket.status, ticket.resolved_at = "open", None
        audit(db, a.tenant_id, "system", "action.executed", "action", a.id, a.action_type)
        _tell_requester(db, a, ticket, "resolved", detail)
    except ProviderError as e:
        a.status = "failed"
        if ticket:
            ticket.status = "escalated"
        audit(db, a.tenant_id, "system", "action.failed", "action", a.id,
              f"provider error: {str(e)[:100]}")
        _tell_requester(db, a, ticket, "escalated")
    db.commit()
    if follow_up is not None and a.status == "done":
        follow_up()                                   # only after the decision is safely stored
    return {"status": a.status}


def _tenant_user(db: Session, tenant_id: int, email: str) -> m.User | None:
    return db.scalar(select(m.User).where(m.User.tenant_id == tenant_id,
                                          m.User.email == email.lower()))


def _deny(db: Session, admin: m.User, status: int, reason: str) -> ServiceError:
    audit(db, admin.tenant_id, admin.email, "action.request_denied", "action", None, reason)
    db.commit()
    return ServiceError(status, reason)


def create_admin_action(db: Session, admin: m.User, action_type: str, target_email: str,
                        group_id: str | None, approver_email: str | None,
                        provider_for: ProviderFactory) -> dict:
    """A tenant admin asks for a risky change; it always needs a named approver."""
    if not admin.is_admin:
        raise ServiceError(403, "tenant admin required")
    if action_type not in ADMIN_ACTIONS:
        raise ServiceError(422, "unsupported action_type")
    target = _tenant_user(db, admin.tenant_id, target_email)
    if not target:
        raise ServiceError(404, "target user not found")

    params = None
    group_name = None
    if action_type in GROUP_ACTIONS:
        if not group_id or not _GROUP_REF.match(group_id):
            raise ServiceError(422, "group_id is missing or has invalid characters")
        try:  # read-only lookup: validates the group exists and gives its canonical id + name
            group = provider_for(db, admin.tenant_id).get_group(group_id)
        except ProviderError as e:
            raise provider_service_error(e) from None
        group_name = group.name
        params = json.dumps({"group_id": group.id, "group_name": group.name[:200]})
    elif action_type == "disable_account":
        if target.is_admin or target.id == admin.id:
            raise _deny(db, admin, 422, "cannot disable an admin or your own account; "
                                        "ask a human administrator")

    if approver_email:
        approver = _tenant_user(db, admin.tenant_id, approver_email)
        if not approver:
            raise ServiceError(404, "approver not found")
        if approver.id != target.manager_id and not approver.is_admin:
            raise _deny(db, admin, 422, "approver must be the target's manager or a tenant admin")
    elif target.manager_id:
        approver = db.get(m.User, target.manager_id)
    else:
        raise _deny(db, admin, 422, "no approver available: target has no manager; name an "
                                    "approver or escalate to a human")
    if approver.id in (admin.id, target.id):
        raise _deny(db, admin, 422, "approver must differ from requester and target; "
                                    "name another approver")

    summary = {"add_to_group": f"Add {target.email} to group {group_name}",
               "remove_from_group": f"Remove {target.email} from group {group_name}",
               "disable_account": f"Disable account {target.email}",
               "enable_account": f"Enable account {target.email}"}[action_type]
    t = m.Ticket(tenant_id=admin.tenant_id, requester_id=admin.id, text=summary,
                 category="account_admin", status="waiting_approval")
    db.add(t)
    db.flush()
    audit(db, admin.tenant_id, admin.email, "ticket.created", "ticket", t.id, "account_admin")
    a = m.ActionRequest(
        tenant_id=admin.tenant_id, ticket_id=t.id, action_type=action_type,
        target_user_id=target.id, requested_by_id=admin.id, approver_id=approver.id,
        params=params, status="pending", expires_at=m.now() + APPROVAL_TTL)
    db.add(a)
    db.flush()
    audit(db, admin.tenant_id, admin.email, "action.requested", "action", a.id,
          f"{action_type} approver_id={approver.id}")
    notify(db, admin.tenant_id, approver.id, t.id, "approval_requested", a.id)
    db.commit()
    return {"ticket_id": t.id, "action_id": a.id, "status": a.status,
            "approver_email": approver.email, "summary": summary}


def list_identity_groups(db: Session, admin: m.User, email: str,
                         provider_for: ProviderFactory) -> list[dict]:
    """Read-only live lookup of a tenant user's groups (tenant admins only)."""
    if not admin.is_admin:
        raise ServiceError(403, "tenant admin required")
    user = _tenant_user(db, admin.tenant_id, email)
    if not user:
        raise ServiceError(404, "user not found")
    try:
        groups = provider_for(db, admin.tenant_id).list_user_groups(user.email)
    except ProviderError as e:
        raise provider_service_error(e) from None
    return [{"id": g.id, "name": g.name} for g in groups]


def resolve_ticket(db: Session, admin: m.User, ticket_id: int, note: str | None) -> dict:
    """A tenant admin closes an open or escalated ticket, optionally with a resolution note."""
    if not admin.is_admin:
        raise ServiceError(403, "tenant admin required")
    t = db.scalar(select(m.Ticket).where(m.Ticket.id == ticket_id,
                                         m.Ticket.tenant_id == admin.tenant_id))
    if not t:
        raise ServiceError(404, "ticket not found")
    if t.status not in ("open", "escalated"):
        raise ServiceError(409, f"ticket is {t.status}; only open or escalated tickets can be "
                                "resolved manually")
    raw = note.strip() if note and note.strip() else None
    clean = redact_secrets(raw)[:2000] if raw else None
    t.status, t.resolved_at, t.resolution_note = "resolved", m.now(), clean
    audit(db, admin.tenant_id, admin.email, "ticket.resolved", "ticket", t.id,
          "manual note=yes" if clean else "manual note=no")
    if raw and redact_secrets(raw) != raw:  # signal only; the content is never recorded
        audit(db, admin.tenant_id, "system", "ticket.secret_redacted", "ticket", t.id)
    notify(db, admin.tenant_id, t.requester_id, t.id, "ticket_resolved")
    db.commit()
    return ticket_out(t)
