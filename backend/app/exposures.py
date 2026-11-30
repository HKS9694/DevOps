"""Recording leaked-credential exposures. Stores only: email, breach name, breach date and the
labels of the data types exposed. There is deliberately no column for anything secret."""
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.breach import Breach
from app.domains import normalize_domain
from app.services import audit

HIGH = {"passwords", "auth tokens", "api keys", "private keys", "session tokens"}
MEDIUM = {"password hints", "security questions and answers", "historical passwords", "usernames",
          "credit cards", "bank account numbers", "social security numbers", "partial credit card data"}


def severity_for(data_classes) -> str:
    """high: a password or token was exposed; medium: material that helps takeover; else low."""
    labels = {c.strip().lower() for c in data_classes}
    if labels & HIGH:
        return "high"
    return "medium" if labels & MEDIUM else "low"


def email_domain(email: str) -> str | None:
    return normalize_domain(email.rsplit("@", 1)[-1]) if "@" in email else None


def record_exposures(db: Session, tenant_id: int, email: str, breaches: list[Breach],
                     verified: set[str]) -> list[m.Exposure]:
    """Stores exposures not seen before and returns the new ones. Refuses addresses outside the
    tenant's verified domains (defence in depth: the scan job already only asks about those)."""
    email = email.strip().lower()
    if email_domain(email) not in verified:
        return []
    user = db.scalar(select(m.User).where(m.User.tenant_id == tenant_id, m.User.email == email))
    known = set(db.scalars(select(m.Exposure.breach_name).where(
        m.Exposure.tenant_id == tenant_id, m.Exposure.email == email)))
    new = []
    for b in breaches:
        if b.name in known:
            continue
        e = m.Exposure(tenant_id=tenant_id, email=email, user_id=user.id if user else None,
                       breach_name=b.name, breach_date=b.date,
                       data_classes=json.dumps(list(b.data_classes)),
                       severity=severity_for(b.data_classes))
        db.add(e)
        known.add(b.name)
        new.append(e)
    if new:
        db.flush()
        for e in new:
            audit(db, tenant_id, "system", "exposure.recorded", "exposure", e.id,
                  f"{e.breach_name} severity={e.severity}")
    return new
