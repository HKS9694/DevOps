"""The daily job: risk score history, digest emails, and delivery of anything queued. One tenant failing never
blocks the others."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.agents import findings as agent_findings
from app.alerts import delivery as alert_delivery
from app.emailer import EmailSender
from app.security_core import notify, scoring
from app.security_core.plans import enabled_modules
from app.shadow_ai import findings as shadow
from app.tenant_status import active_clause


def run_daily(db: Session, sender: EmailSender | None) -> dict:
    out = {"tenants": 0, "scored": 0, "digests": 0, "failed": 0}
    for tid in db.scalars(select(m.Tenant.id).where(active_clause()).order_by(m.Tenant.id)).all():
        t = db.get(m.Tenant, tid)
        if not enabled_modules(t):
            continue
        out["tenants"] += 1
        try:
            if "shadow_ai" in enabled_modules(t):
                shadow.sync(db, tid)
            if "agent_firewall" in enabled_modules(t):
                agent_findings.sync(db, tid)
            scoring.record(db, tid)
            out["scored"] += 1
            if notify.digest_age_ok(db, tid) and notify.queue_digest(db, tid):
                out["digests"] += 1
            db.commit()
        except Exception:  # noqa: BLE001 - isolate tenants
            db.rollback()
            out["failed"] += 1
    out["delivery"] = notify.deliver_queued(db, sender)
    out["alerts"] = alert_delivery.run(db)
    return out
