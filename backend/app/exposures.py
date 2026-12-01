"""Recording leaked-credential exposures. Stores only: email, breach name, breach date and the
labels of the data types exposed. There is deliberately no column for anything secret."""
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.breach import Breach
from app.domains import email_domain_of
from app.services import audit

HIGH = {"passwords", "auth tokens", "api keys", "private keys", "session tokens"}
MEDIUM = {"password hints", "security questions and answers", "historical passwords", "usernames",
          "credit cards", "bank account numbers", "social security numbers", "partial credit card data"}


RECENT_DAYS = 365          # a breach this new is still being passed around: one step more serious
OLD_DAYS = 7 * 365         # a breach this old has mostly been acted on or aged out: one step less serious
ORDER = ("low", "medium", "high")


def _age_days(breach_date: str | None, now: datetime | None) -> int | None:
    try:
        d = datetime.fromisoformat(str(breach_date)[:10]).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return ((now or datetime.now(timezone.utc)) - d).days


def severity_for(data_classes, breach_date: str | None = None, now: datetime | None = None) -> str:
    """By the kind of data first: high = a password or token was exposed; medium = material that helps takeover; else low.
    Then by how recent the breach is (when its date is known): within a year it counts one step higher, and material that only helps takeover
    (not a password itself) counts one step lower once the breach is over seven years old. A leaked password is never downgraded for age:
    it is still a risk wherever it was reused."""
    labels = {c.strip().lower() for c in data_classes}
    base = "high" if labels & HIGH else "medium" if labels & MEDIUM else "low"
    age = _age_days(breach_date, now)
    if age is None:
        return base
    i = ORDER.index(base)
    if age <= RECENT_DAYS:
        i = min(i + 1, 2)
    elif age > OLD_DAYS and base == "medium":
        i = 0
    return ORDER[i]


def record_exposures(db: Session, tenant_id: int, email: str, breaches: list[Breach],
                     verified: set[str]) -> list[m.Exposure]:
    """Stores exposures not seen before and returns the new ones. Refuses addresses outside the
    tenant's verified domains (defence in depth: the scan job already only asks about those)."""
    email = email.strip().lower()
    if email_domain_of(email) not in verified:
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
                       severity=severity_for(b.data_classes, b.date))
        db.add(e)
        known.add(b.name)
        new.append(e)
    if new:
        db.flush()
        for e in new:
            audit(db, tenant_id, "system", "exposure.recorded", "exposure", e.id,
                  f"{e.breach_name} severity={e.severity}")
    return new
