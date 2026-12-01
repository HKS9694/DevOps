"""Free single-address breach check (public, no account).

Safety properties, each covered by tests:
- Only the address that proves it controls the mailbox (single-use link, 30 minutes) is ever looked
  up. No domain is scanned, so an unverified domain is never touched.
- The response is identical whether or not the address is in any breach, and whether or not the
  email could be delivered; the result is shown only to whoever holds the emailed link.
- Only a count and a severity band are kept; breach names and data are never returned or stored.
- Addresses and IPs appear in the database only as peppered hashes; the address itself is kept
  encrypted only until the check runs (or the link expires).
- Limits per IP, per address, per domain and a global daily lookup budget, all counted in the DB.
No CAPTCHA here: put a bot challenge (e.g. Cloudflare Turnstile) at the edge.
"""
import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.breach import BreachSource, BreachSourceError
from app.emailer import EmailError, EmailSender
from app.exposures import severity_for

CONSENT_VERSION = "2026-11-v1"
CONSENT_TEXT = (
    "[PLACEHOLDER - pending legal review] I confirm this is my own work email address. I agree that "
    "it may be checked once against a licensed database of publicly reported data breaches, and that "
    "only the number of breaches and a severity band are kept for 30 days. This is readiness "
    "guidance, not legal advice."
)
TOKEN_TTL = timedelta(minutes=30)
RETENTION = timedelta(days=30)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+$")

GUIDANCE = {
    "none": "No known breach was found for this address. This is not a guarantee: keep using unique "
            "passwords and multi-factor authentication.",
    "low": "This address appears in a breach that did not include passwords. Watch for phishing.",
    "medium": "This address appears in a breach that exposed data useful for account takeover. "
              "Use unique passwords and turn on multi-factor authentication.",
    "high": "This address appears in a breach that exposed passwords or sign-in tokens. Change any "
            "password you have reused and turn on multi-factor authentication.",
}


class FreeScanError(Exception):
    """kind: not_configured | invalid | consent | rate_limited | busy | not_found | unavailable"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _pepper() -> bytes:
    p = os.environ.get("FREE_SCAN_PEPPER", "")
    if len(p) < 16:
        raise FreeScanError("not_configured")
    return p.encode()


def _h(kind: str, value: str) -> str:
    return hmac.new(_pepper(), f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()


def _limits() -> dict[str, int]:
    def n(name, default):
        try:
            return max(1, int(os.environ.get(name, default)))
        except ValueError:
            return default
    return {"ip": n("FREE_SCAN_PER_IP_HOUR", 5), "email": n("FREE_SCAN_PER_EMAIL_DAY", 3),
            "domain": n("FREE_SCAN_PER_DOMAIN_DAY", 20), "budget": n("FREE_SCAN_DAILY_BUDGET", 200)}


def normalize_email(raw: str) -> str:
    e = (raw or "").strip().lower()
    if len(e) > 254 or not EMAIL_RE.match(e):
        raise FreeScanError("invalid")
    return e


def _count(db: Session, key: str, since: datetime) -> int:
    return db.scalar(select(func.count()).select_from(m.RateLimitEvent).where(
        m.RateLimitEvent.key == key, m.RateLimitEvent.created_at >= since)) or 0


def _hit(db: Session, key: str, limit: int, window: timedelta, now: datetime) -> None:
    if _count(db, key, now - window) >= limit:
        raise FreeScanError("rate_limited")


def request_scan(db: Session, email: str, consent: bool, ip: str, sender: EmailSender | None,
                 base_url: str) -> None:
    """Sends the verification link. Returns normally in every case the caller should treat the
    same (delivered or not); raises only for invalid input, missing consent or rate limiting."""
    if sender is None or not base_url:
        raise FreeScanError("not_configured")
    pepper_ok = _pepper()  # noqa: F841 - fail closed if unset
    email = normalize_email(email)
    if consent is not True:
        raise FreeScanError("consent")
    now = _now()
    limits = _limits()
    keys = {"ip": _h("ip", ip or "unknown"), "email": _h("email", email),
            "domain": _h("domain", email.split("@")[1])}
    # Per-IP and global limits answer 429: they say nothing about any address. The per-address and per-domain
    # limits do NOT: answering 429 there would reveal that someone recently asked about an address, so the
    # request gets the same "check your email" answer and nothing is sent.
    _hit(db, "ip:" + keys["ip"], limits["ip"], timedelta(hours=1), now)
    db.add(m.RateLimitEvent(key="ip:" + keys["ip"], created_at=now))
    if (_count(db, "email:" + keys["email"], now - timedelta(days=1)) >= limits["email"]
            or _count(db, "domain:" + keys["domain"], now - timedelta(days=1)) >= limits["domain"]):
        db.commit()
        return
    for k in ("email", "domain"):
        db.add(m.RateLimitEvent(key=f"{k}:{keys[k]}", created_at=now))
    token = secrets.token_urlsafe(32)
    db.add(m.FreeScan(token_hash=_h("token", token), email_hash=keys["email"],
                      email_enc=crypto.encrypt(email), consent_version=CONSENT_VERSION,
                      created_at=now, expires_at=now + TOKEN_TTL))
    db.commit()
    link = f"{base_url.rstrip('/')}/free-scan/verify#{token}"
    try:
        sender.send(email, "Confirm your free breach check (EsySecure Watch)",
                    "EsySecure Watch: someone asked for a one-time check of this address against known data "
                    f"breaches.\n\nIf that was you, open this link within 30 minutes:\n{link}\n\n"
                    "If not, ignore this email; nothing will be checked.")
    except EmailError:
        pass   # same response either way; the user can retry within the limits


def complete_scan(db: Session, token: str, source: BreachSource | None) -> dict:
    now = _now()
    if source is None:
        raise FreeScanError("not_configured")
    row = db.scalar(select(m.FreeScan).where(m.FreeScan.token_hash == _h("token", token or "")))
    if row is None or row.used_at is not None or _aware(row.expires_at) <= now or not row.email_enc:
        raise FreeScanError("not_found")
    limits = _limits()
    day_start = now - timedelta(days=1)
    if _count(db, "lookup:global", day_start) >= limits["budget"]:
        raise FreeScanError("busy")
    # Claim the token first so two concurrent clicks cannot both run a lookup.
    claimed = db.execute(update(m.FreeScan).where(m.FreeScan.id == row.id, m.FreeScan.used_at.is_(None))
                         .values(used_at=now)).rowcount
    if claimed != 1:
        db.rollback()
        raise FreeScanError("not_found")
    email = crypto.decrypt(row.email_enc)
    db.add(m.RateLimitEvent(key="lookup:global", created_at=now))
    db.commit()
    try:
        breaches = source.lookup_email(email)
    except BreachSourceError:
        db.execute(update(m.FreeScan).where(m.FreeScan.id == row.id).values(used_at=None))
        db.commit()
        raise FreeScanError("unavailable") from None
    classes = [c for b in breaches for c in b.data_classes]
    severity = severity_for(classes) if breaches else "none"
    db.execute(update(m.FreeScan).where(m.FreeScan.id == row.id).values(
        email_enc=None, breach_count=len(breaches), severity=severity))
    db.commit()
    return {"breach_count": len(breaches), "severity": severity, "guidance": GUIDANCE[severity]}


def purge(db: Session, now: datetime | None = None) -> dict:
    now = now or _now()
    expired = db.execute(update(m.FreeScan).where(
        m.FreeScan.expires_at < now, m.FreeScan.email_enc.is_not(None)).values(email_enc=None)).rowcount
    old = db.execute(delete(m.FreeScan).where(m.FreeScan.created_at < now - RETENTION)).rowcount
    events = db.execute(delete(m.RateLimitEvent).where(
        m.RateLimitEvent.created_at < now - timedelta(days=2))).rowcount
    db.commit()
    return {"emails_cleared": expired, "scans_deleted": old, "rate_events_deleted": events}
