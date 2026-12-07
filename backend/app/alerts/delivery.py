"""Alert delivery, outbox style (like the email alerts in security_core/notify.py).

`queue_for_findings` runs in the same transaction as the finding and writes one queued row per matching destination.
`deliver_queued` (a job) sends the queued rows through the connectors, records the outcome, and retries temporary failures
with a growing wait. A destination without a connector yet, or a paused one, keeps its rows queued: nothing is lost.
"""
import json
import os
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.alerts import destinations as D
from app.alerts.model import Alert, Config, Connector, SendError
from app.security_core.plans import module_enabled
from app.services import audit

BACKOFF = (timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=30), timedelta(hours=2))
SEV_RANK = {s: i for i, s in enumerate(D.SEVERITIES)}


def max_attempts() -> int:
    try:
        return max(1, int(os.environ.get("ALERT_MAX_ATTEMPTS", "5")))
    except ValueError:
        return 5


def wants(d: m.AlertDestination, f: m.SecurityFinding) -> bool:
    return d.enabled and f.module in d.modules.split(",") and SEV_RANK[f.severity] >= SEV_RANK.get(d.min_severity, 2)


def queue_for_findings(db: Session, tenant_id: int, findings: list[m.SecurityFinding]) -> int:
    """Queue one delivery per (destination, finding) that the destination's rule asks for. Returns how many were queued."""
    if not findings:
        return 0
    t = db.get(m.Tenant, tenant_id)
    dests = list(db.scalars(select(m.AlertDestination).where(m.AlertDestination.tenant_id == tenant_id, m.AlertDestination.enabled.is_(True))
                            .order_by(m.AlertDestination.id)))
    if not dests:
        return 0
    n = 0
    for f in findings:
        if f.tenant_id != tenant_id or not module_enabled(t, f.module):
            continue
        for d in dests:
            if not wants(d, f):
                continue
            if db.scalar(select(m.AlertDelivery.id).where(m.AlertDelivery.tenant_id == tenant_id, m.AlertDelivery.destination_id == d.id,
                                                          m.AlertDelivery.finding_id == f.id, m.AlertDelivery.status == "queued")):
                continue                                   # already waiting: never two messages for one thing
            db.add(m.AlertDelivery(tenant_id=tenant_id, destination_id=d.id, finding_id=f.id, mode="instant"))
            n += 1
    return n


def _cfg(d: m.AlertDestination) -> Config:
    try:
        secret = json.loads(crypto.decrypt(d.secret_enc)) if d.secret_enc else {}
    except (crypto.CryptoError, ValueError):
        raise SendError("bad_secret") from None
    return Config(d.kind, json.loads(d.public_json or "{}"), secret)


def _alert(db: Session, row: m.AlertDelivery) -> Alert:
    base = os.environ.get("PUBLIC_WEB_URL", "").rstrip("/")
    link = f"{base}/security" if base else ""
    if row.finding_id is None:
        return Alert("low", "Test message from EsySecure Watch", "test",
                     "This is a test. Your alert destination works. You can close or delete this.", link, None, test=True)
    f = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.id == row.finding_id, m.SecurityFinding.tenant_id == row.tenant_id))
    if f is None:
        raise SendError("finding_gone")
    why = (f.why or "").strip().splitlines()[0][:300] if (f.why or "").strip() else ""
    return Alert(f.severity, f.title, f.module, why, link, f.id)


def attempt(db: Session, row: m.AlertDelivery, connectors: dict[str, Connector], now: datetime | None = None) -> bool:
    """One send. Updates the row, the destination and the audit log; the caller commits. True when delivered."""
    now = now or m.now()
    d = db.scalar(select(m.AlertDestination).where(m.AlertDestination.id == row.destination_id, m.AlertDestination.tenant_id == row.tenant_id))
    if d is None:
        row.status, row.reason = "failed", "destination_gone"
        return False
    row.attempts += 1
    try:
        conn = connectors.get(d.kind)
        if conn is None:
            raise SendError("not_available")
        row.external_ref = conn.send(_cfg(d), _alert(db, row))
    except SendError as e:
        d.last_error = e.code[:40]
        row.reason = e.code[:40]
        if e.retry and row.attempts < max_attempts():
            row.next_try_at = now + BACKOFF[min(row.attempts - 1, len(BACKOFF) - 1)]
        else:
            row.status, row.next_try_at = "failed", None
            audit(db, row.tenant_id, "system", "alert.failed", "alert_delivery", row.id, f"{d.kind} to destination {d.id}: {e.code}")
        return False
    row.status, row.sent_at, row.reason, row.next_try_at = "sent", now, None, None
    d.last_ok_at, d.last_error = now, None
    audit(db, row.tenant_id, "system", "alert.sent", "alert_delivery", row.id,
          f"{d.kind} to destination {d.id}" + (f", ref {row.external_ref}" if row.external_ref else ""))
    return True


def deliver_queued(db: Session, connectors: dict[str, Connector], limit: int = 200, now: datetime | None = None) -> dict:
    """Send what is due. Paused destinations and kinds without a connector stay queued ("waiting")."""
    now = now or m.now()
    out = {"sent": 0, "failed": 0, "retry": 0, "waiting": 0}
    rows = list(db.scalars(select(m.AlertDelivery).where(m.AlertDelivery.status == "queued").order_by(m.AlertDelivery.id).limit(limit)))
    for row in rows:
        due = row.next_try_at
        if due is not None and (due if due.tzinfo else due.replace(tzinfo=now.tzinfo)) > now:
            out["retry"] += 1
            continue
        d = db.scalar(select(m.AlertDestination).where(m.AlertDestination.id == row.destination_id, m.AlertDestination.tenant_id == row.tenant_id))
        if d is not None and (not d.enabled or d.kind not in connectors):
            out["waiting"] += 1
            continue
        if attempt(db, row, connectors, now):
            out["sent"] += 1
        elif row.status == "failed":
            out["failed"] += 1
        else:
            out["retry"] += 1
        db.commit()
    db.commit()
    return out


def run(db: Session) -> dict:
    """The job entry point: deliver what is due with this deployment's connectors."""
    from app.deps import get_alert_connectors
    return deliver_queued(db, get_alert_connectors())
