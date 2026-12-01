"""The website's contact form: support, project and demo requests. Public, so it is small and defensive: strict fields, a hidden honeypot,
rate limits per visitor, per address and per day, secrets removed from the message, nothing echoed back. The enquiry is stored first; the
email to our team is a courtesy, so an email outage never loses a message."""
import hashlib
import hmac
import os
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import models as m
from app.emailer import EmailError, EmailSender
from app.redaction import redact_secrets

CONSENT_VERSION = "2026-12-v1"
CONSENT_TEXT = ("[PLACEHOLDER - pending legal review] We will use your name, email, company and message only to reply to this enquiry and to "
                "follow up on it. We keep it for up to a year. We do not sell it. Do not put passwords or other secrets in your message.")
KINDS = ("support", "project", "demo", "general")
PRODUCTS = ("", "esyit_manage", "esysecure_watch")
RETENTION = timedelta(days=365)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]")
LABEL = {"support": "Support", "project": "Project", "demo": "Demo", "general": "General"}
PRODUCT_LABEL = {"": "no product chosen", "esyit_manage": "EsyIT Manage", "esysecure_watch": "EsySecure Watch"}


class EnquiryError(Exception):
    """kind: invalid | consent | rate_limited | not_configured"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _h(kind: str, value: str) -> str:
    pepper = os.environ.get("FREE_SCAN_PEPPER", "")
    if len(pepper) < 16:
        raise EnquiryError("not_configured")
    return hmac.new(pepper.encode(), f"enq-{kind}:{value}".encode(), hashlib.sha256).hexdigest()


def _limits() -> dict[str, int]:
    def n(name, default):
        try:
            return max(1, int(os.environ.get(name, default)))
        except ValueError:
            return default
    return {"ip": n("ENQUIRY_PER_IP_HOUR", 5), "email": n("ENQUIRY_PER_EMAIL_DAY", 3), "budget": n("ENQUIRY_DAILY_BUDGET", 100)}


def _count(db: Session, key: str, since: datetime) -> int:
    return db.scalar(select(func.count()).select_from(m.RateLimitEvent).where(m.RateLimitEvent.key == key, m.RateLimitEvent.created_at >= since)) or 0


def _line(value: str, limit: int) -> str:
    return _CONTROL.sub(" ", " ".join(str(value or "").split())).strip()[:limit]


def submit(db: Session, *, kind: str, product: str, name: str, email: str, company: str, message: str, consent: bool, website: str,
           ip: str, sender: EmailSender | None, notify_to: str) -> m.Enquiry | None:
    """Returns the stored enquiry, or None when the hidden field was filled (a bot): that looks like success and stores nothing."""
    if website:
        return None
    if kind not in KINDS or product not in PRODUCTS:
        raise EnquiryError("invalid")
    name, company = _line(name, 100), _line(company, 120)
    email = (email or "").strip().lower()
    body = redact_secrets(_CONTROL.sub(" ", str(message or "").replace("\r\n", "\n")).strip())
    if not name or len(email) > 254 or not EMAIL_RE.match(email) or not (10 <= len(body) <= 2000):
        raise EnquiryError("invalid")
    if consent is not True:
        raise EnquiryError("consent")
    now = _now()
    limits = _limits()
    keys = {"ip": _h("ip", ip or "unknown"), "email": _h("email", email)}
    if (_count(db, "enq-ip:" + keys["ip"], now - timedelta(hours=1)) >= limits["ip"]
            or _count(db, "enq-email:" + keys["email"], now - timedelta(days=1)) >= limits["email"]
            or _count(db, "enq-budget", now - timedelta(days=1)) >= limits["budget"]):
        raise EnquiryError("rate_limited")
    for k in ("enq-ip:" + keys["ip"], "enq-email:" + keys["email"], "enq-budget"):
        db.add(m.RateLimitEvent(key=k, created_at=now))
    row = m.Enquiry(kind=kind, product=product, name=name, email=email, company=company, message=body, consent_version=CONSENT_VERSION,
                    ip_hash=keys["ip"], created_at=now)
    db.add(row)
    db.commit()                                              # stored before anything else can fail
    if sender is not None and notify_to:
        try:
            sender.send(notify_to, f"[Esy Shapes] New {LABEL[kind].lower()} enquiry ({PRODUCT_LABEL[product]})",
                        f"Type: {LABEL[kind]}\nProduct: {PRODUCT_LABEL[product]}\nFrom: {name}" + (f" ({company})" if company else "") + f" <{email}>\n\n{body}\n")
            row.notified = True
            db.commit()
        except EmailError:
            db.rollback()
    return row


def purge(db: Session, now: datetime | None = None) -> int:
    n = db.execute(delete(m.Enquiry).where(m.Enquiry.created_at < (now or _now()) - RETENTION)).rowcount
    db.commit()
    return n
