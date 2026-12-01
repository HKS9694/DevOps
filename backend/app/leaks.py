"""The daily leaked-credential scan and what happens after a new exposure is found.

Safety rules in code:
 - only tenants with the module switched on, and only domains whose DNS proof still holds;
 - only addresses on those verified domains are ever looked up or stored;
 - a cost/volume budget per run; one failing lookup never blocks the others;
 - alerts, notifications and (opt-in) reset requests go through the normal ticket, notification
   and approval machinery. Nothing changes in a customer's identity system without an approver.
"""
import json
import os
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.breach import Breach, BreachSource, BreachSourceError
from app.domains import DnsResolver, email_domain_of, recheck_verified, verified_domains
from app.exposures import record_exposures
from app.security_core import adapters
from app.security_core import notify as security_notify
from app.security_core.plans import enabled_clause
from app.services import APPROVAL_TTL, audit, notify

DEFAULT_MAX_LOOKUPS = 2000
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class ScanSummary:
    tenants: int = 0
    domains_checked: int = 0
    domains_lost: int = 0          # DNS proof gone: skipped and un-verified
    lookups: int = 0
    new_exposures: int = 0
    alerts: int = 0
    errors: int = 0
    stopped: str | None = None     # why the run ended early, if it did


def max_lookups() -> int:
    try:
        return max(1, int(os.environ.get("LEAKS_MAX_LOOKUPS", "") or DEFAULT_MAX_LOOKUPS))
    except ValueError:
        return DEFAULT_MAX_LOOKUPS


def scan_mode() -> str:
    """"emails": look up each known employee address (default, works with any provider plan).
    "domain": one domain search per domain (needs the domain verified at the provider as well)."""
    return "domain" if os.environ.get("LEAKS_MODE", "").lower() == "domain" else "emails"


def scan_all(db: Session, source: BreachSource, dns: DnsResolver, *, budget: int | None = None,
             pace: float = 0.0, sleep: Callable[[float], None] = time.sleep) -> dict:
    summary = ScanSummary()
    budget = max_lookups() if budget is None else budget
    tenants = db.scalars(select(m.Tenant).where(enabled_clause("leaks"))
                         .order_by(m.Tenant.id)).all()
    for tenant in tenants:
        if summary.stopped:
            break
        scan_tenant(db, tenant, source, dns, summary, budget, pace, sleep)
        summary.tenants += 1
    return asdict(summary)


def scan_tenant(db: Session, tenant: m.Tenant, source: BreachSource, dns: DnsResolver,
                summary: ScanSummary, budget: int, pace: float, sleep) -> None:
    started = m.now()
    domains = []
    for d in verified_domains(db, tenant.id):
        summary.domains_checked += 1
        if recheck_verified(db, d, dns):
            domains.append(d.domain)
        else:
            summary.domains_lost += 1
    if not domains:
        return
    verified = set(domains)
    found: dict[str, list[m.Exposure]] = {}
    details: dict[str, Breach] = {}

    def detail_for(name: str) -> Breach:
        if name not in details:
            details[name] = source.breach_details(name)
        return details[name]

    def record(email: str, breaches: list[Breach]) -> None:
        new = record_exposures(db, tenant.id, email, breaches, verified)
        if new:
            found.setdefault(email, []).extend(new)
            summary.new_exposures += len(new)

    try:
        if scan_mode() == "domain":
            for domain in domains:
                if summary.lookups >= budget:
                    summary.stopped = "budget_exhausted"
                    break
                summary.lookups += 1
                for alias, names in source.lookup_domain(domain).items():
                    record(f"{alias}@{domain}", [detail_for(n) for n in names])
        else:
            users = [u for u in db.scalars(select(m.User).where(m.User.tenant_id == tenant.id)
                                           .order_by(m.User.leak_last_checked_at.is_not(None),
                                                     m.User.leak_last_checked_at, m.User.id))
                     if email_domain_of(u.email) in verified]
            consecutive = 0
            for u in users:
                if summary.lookups >= budget:
                    summary.stopped = "budget_exhausted"
                    break
                summary.lookups += 1
                try:
                    breaches = source.lookup_email(u.email)
                    consecutive = 0
                except BreachSourceError as e:
                    if e.reason in ("auth", "rate_limited"):
                        raise
                    summary.errors += 1
                    consecutive += 1
                    if consecutive >= 5:
                        summary.stopped = "source_unavailable"
                        break
                    continue
                record(u.email, breaches)
                u.leak_last_checked_at = m.now()
                db.commit()
                if pace:
                    sleep(pace)
    except BreachSourceError as e:
        summary.errors += 1
        summary.stopped = e.reason       # auth / rate_limited / ...: stop everything, try tomorrow
    for email, exposures in found.items():
        raise_alert(db, tenant, email, exposures)
        summary.alerts += 1
    db.flush()
    created = adapters.sync_exposures(db, tenant.id)           # shared findings layer (dashboard, score, notifications)
    security_notify.queue_instant(db, tenant.id, created)
    adapters.sync_assets(db, tenant.id)
    adapters.record_scan(db, tenant.id, "leaks", "failed" if summary.stopped in ("auth", "rate_limited", "source_unavailable") else "done",
                         started, summary.stopped, len(created))
    db.commit()


def _names(exposures: list[m.Exposure]) -> str:
    names = [e.breach_name for e in exposures]
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def request_password_reset(db: Session, tenant: m.Tenant, user: m.User, ticket: m.Ticket) -> m.ActionRequest | None:
    """A password-reset request for the manager to approve (never applied before approval; the tenant's opt-in decides
    whether it also signs the user out everywhere). None when the user has no manager other than themselves."""
    if not user.manager_id or user.manager_id == user.id:
        return None
    params = {"reason": "leak_alert", "revoke_sessions": bool(tenant.leak_revoke_sessions)}
    action = m.ActionRequest(
        tenant_id=tenant.id, ticket_id=ticket.id, action_type="password_reset",
        target_user_id=user.id, requested_by_id=user.id, approver_id=user.manager_id,
        params=json.dumps(params), status="pending", expires_at=m.now() + APPROVAL_TTL)
    db.add(action)
    db.flush()
    ticket.status = "waiting_approval"
    audit(db, tenant.id, "system", "action.requested", "action", action.id,
          f"password_reset reason=leak_alert approver_id={action.approver_id}")
    notify(db, tenant.id, user.manager_id, ticket.id, "approval_requested", action.id)
    return action


def raise_alert(db: Session, tenant: m.Tenant, email: str, exposures: list[m.Exposure]) -> m.Ticket:
    """One ticket per address per run, notifications to the admins (and, if allowed, the person),
    and with the tenant's opt-in a password-reset request for the manager to approve."""
    user = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id, m.User.email == email))
    admins = db.scalars(select(m.User).where(m.User.tenant_id == tenant.id,
                                             m.User.is_admin.is_(True)).order_by(m.User.id)).all()
    if not admins:
        return None
    high = [e for e in exposures if e.severity == "high"]
    worst = max((e.severity for e in exposures), key=SEVERITY_ORDER.get)
    text = (f"Security alert: {email} appears in {len(exposures)} known data breach"
            f"{'es' if len(exposures) != 1 else ''}: {_names(exposures)}."
            + (f" Passwords were exposed in {len(high)} of them." if high else "")
            + " Any password used for this account should be changed wherever it was reused.")
    requester = user if (user and tenant.leak_notify_users) else admins[0]
    ticket = m.Ticket(tenant_id=tenant.id, requester_id=requester.id, text=text,
                      category="security_alert", status="escalated", classifier="rules")
    db.add(ticket)
    db.flush()
    audit(db, tenant.id, "system", "ticket.created", "ticket", ticket.id, "security_alert")
    for e in exposures:
        e.alerted_at = m.now()
    summary = f"{email}: {len(exposures)} new exposure(s), worst severity {worst}"
    for a in admins:
        notify(db, tenant.id, a.id, ticket.id, "exposure_alert", detail=summary[:500])
    if user and tenant.leak_notify_users:
        notify(db, tenant.id, user.id, ticket.id, "exposure_alert_user",
               detail=f"Breaches: {_names(exposures)}"[:500])

    if tenant.leak_auto_reset and user and high:
        request_password_reset(db, tenant, user, ticket)
    return ticket
