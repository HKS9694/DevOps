"""Alerts for the shared findings layer, outbox style (like the bot notifications): scans only QUEUE alerts, in the
same transaction as the finding; a separate delivery step sends them and records the outcome.

- High and critical findings alert at once: an email to the company admins, plus (for modules that do not already
  raise their own ticket and chat message, i.e. every new module) a security-alert ticket and chat notification.
- Everything else waits for the daily digest (also emailed to the admins).
- A failed email never loses a finding: it is recorded as failed and the finding goes into the next digest.
Recipients are the company's administrators. Messages carry titles and ids that an admin may see, never secrets.
"""
import json
import os
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.alerts import delivery as alert_delivery
from app.emailer import EmailError, EmailSender
from app.security_core import scoring
from app.security_core.findings import ACTIVE
from app.security_core.plans import module_enabled
from app.services import audit, notify

INSTANT = ("high", "critical")
OWN_CHAT = {"leaks", "cloud"}              # these modules already raise their own ticket and chat message
MAX_LISTED = 20
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _admins(db: Session, tenant_id: int) -> list[m.User]:
    return list(db.scalars(select(m.User).where(m.User.tenant_id == tenant_id, m.User.is_admin.is_(True)).order_by(m.User.id)))


def _enabled(db: Session, tenant_id: int, findings: list[m.SecurityFinding]) -> list[m.SecurityFinding]:
    t = db.get(m.Tenant, tenant_id)
    return [f for f in findings if f.tenant_id == tenant_id and module_enabled(t, f.module)]


def queue_instant(db: Session, tenant_id: int, findings: list[m.SecurityFinding]) -> int:
    """Queue alerts for new (or reopened) high/critical findings. Returns how many findings were queued."""
    alert_delivery.queue_for_findings(db, tenant_id, findings)       # tickets / chat / webhook destinations, by their own rules
    todo = [f for f in _enabled(db, tenant_id, findings) if f.severity in INSTANT and f.alerted_at is None]
    admins = _admins(db, tenant_id)
    if not todo or not admins:
        return 0
    now = m.now()
    ids = [f.id for f in todo]
    generic = [f for f in todo if f.module not in OWN_CHAT]
    if generic:
        titles = "; ".join(f.title for f in generic[:3]) + (f"; and {len(generic) - 3} more" if len(generic) > 3 else "")
        ticket = m.Ticket(tenant_id=tenant_id, requester_id=admins[0].id, category="security_alert", status="escalated", classifier="rules",
                          text=f"Security alert: {len(generic)} new high-severity finding(s): {titles}. Review them on the Security page. Advisory only.")
        db.add(ticket)
        db.flush()
        audit(db, tenant_id, "system", "ticket.created", "ticket", ticket.id, "security_alert")
        for a in admins:
            notify(db, tenant_id, a.id, ticket.id, "security_alert", detail=f"{len(generic)} new high-severity finding(s): {titles}"[:500])
            db.add(m.SecurityAlert(tenant_id=tenant_id, finding_ids=json.dumps([f.id for f in generic]), channel="chat", mode="instant",
                                   recipient_id=a.id, status="sent", sent_at=now))
    for a in admins:
        db.add(m.SecurityAlert(tenant_id=tenant_id, finding_id=ids[0], finding_ids=json.dumps(ids), channel="email", mode="instant",
                               recipient_id=a.id, status="queued"))
    for f in todo:
        f.alerted_at = now
    return len(todo)


def queue_digest(db: Session, tenant_id: int, now: datetime | None = None) -> int:
    """Queue one digest email per admin covering every active finding nobody has been told about yet."""
    now = now or m.now()
    t = db.get(m.Tenant, tenant_id)
    pending = [f for f in db.scalars(select(m.SecurityFinding).where(
        m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.status.in_(ACTIVE), m.SecurityFinding.alerted_at.is_(None)))
        if module_enabled(t, f.module)]
    admins = _admins(db, tenant_id)
    if not pending or not admins:
        return 0
    ids = [f.id for f in sorted(pending, key=lambda f: (ORDER[f.severity], f.id))]
    for a in admins:
        db.add(m.SecurityAlert(tenant_id=tenant_id, finding_ids=json.dumps(ids), channel="email", mode="digest", recipient_id=a.id, status="queued"))
    for f in pending:
        f.alerted_at = now
    return len(pending)


def _compose(db: Session, tenant_id: int, alert: m.SecurityAlert) -> tuple[str, str]:
    ids = json.loads(alert.finding_ids or "[]")
    fs = sorted(db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.id.in_(ids))),
                key=lambda f: (ORDER[f.severity], f.id))
    score = scoring.compute(db, tenant_id).score
    kind = "Security alert" if alert.mode == "instant" else "Daily security digest"
    lines = [f"- [{f.severity.upper()}] {f.title}" for f in fs[:MAX_LISTED]]
    if len(fs) > MAX_LISTED:
        lines.append(f"- ...and {len(fs) - MAX_LISTED} more")
    base = os.environ.get("PUBLIC_WEB_URL", "").rstrip("/")
    body = (f"{kind}: {len(fs)} new finding(s).\n\n" + "\n".join(lines) + f"\n\nAdvisory risk score: {score} / 100 (higher is better).\n"
            + (f"Review and act on them here: {base}/security\n" if base else "")
            + "\nThis is advisory information from automated checks, not a guarantee. You receive it because you are an administrator.\n\n- EsySecure Watch\n")
    return f"[EsySecure Watch] {kind}: {len(fs)} new finding(s)", body


def deliver_queued(db: Session, sender: EmailSender | None, limit: int = 200) -> dict:
    """Send queued email alerts. With no sender configured nothing is sent and nothing is lost: alerts stay queued."""
    out = {"sent": 0, "failed": 0, "waiting": 0}
    queued = list(db.scalars(select(m.SecurityAlert).where(m.SecurityAlert.channel == "email", m.SecurityAlert.status == "queued")
                             .order_by(m.SecurityAlert.id).limit(limit)))
    if sender is None:
        out["waiting"] = len(queued)
        return out
    for a in queued:
        user = db.scalar(select(m.User).where(m.User.id == a.recipient_id, m.User.tenant_id == a.tenant_id))
        if user is None:
            a.status, a.reason = "failed", "no_recipient"
            out["failed"] += 1
            continue
        subject, body = _compose(db, a.tenant_id, a)
        try:
            sender.send(user.email, subject, body)
            a.status, a.sent_at = "sent", m.now()
            out["sent"] += 1
        except EmailError as e:
            a.status, a.reason = "failed", e.reason[:80]
            out["failed"] += 1
            for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == a.tenant_id,
                                                                m.SecurityFinding.id.in_(json.loads(a.finding_ids or "[]")))):
                f.alerted_at = None                      # the next digest picks it up: a failed email must not lose a finding
        db.commit()
    db.commit()
    return out


def last_digest(db: Session, tenant_id: int) -> datetime | None:
    return db.scalar(select(m.SecurityAlert.created_at).where(m.SecurityAlert.tenant_id == tenant_id, m.SecurityAlert.mode == "digest")
                     .order_by(m.SecurityAlert.id.desc()).limit(1))


def digest_age_ok(db: Session, tenant_id: int, now: datetime | None = None, min_hours: int = 20) -> bool:
    """At most one digest per roughly a day, even if the job runs twice."""
    last = last_digest(db, tenant_id)
    if last is None:
        return True
    now = now or m.now()
    return now - (last if last.tzinfo else last.replace(tzinfo=now.tzinfo)) >= timedelta(hours=min_hours)
