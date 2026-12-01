"""Proving ownership of an email domain (CLAUDE.md rule 7: nothing is scanned unverified).

A tenant claims a domain and publishes `it-helpdesk-verify=<token>` as a TXT record on
`_it-helpdesk-verify.<domain>`. Only then is the domain "verified" and eligible for scanning. The
job re-checks the record on every run: if it disappears (the domain changed hands, or someone
removed it), scanning stops. A domain is verified for at most one tenant at a time.
"""
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.services import audit

RECORD_PREFIX = "_it-helpdesk-verify."
VALUE_PREFIX = "it-helpdesk-verify="
MAX_DOMAINS_PER_TENANT = 20
TOKEN_TTL = timedelta(days=7)          # an unused verification token stops being accepted after a week; ask for a fresh one

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^([a-z]{2,24}|xn--[a-z0-9-]{2,59})$")
# Internal / reserved suffixes can never be proven by a public DNS record.
_RESERVED = {"localhost", "local", "internal", "intranet", "lan", "home", "corp", "test", "invalid",
             "example", "onion", "arpa", "localdomain", "private"}
# Consumer mailbox providers: nobody can publish DNS records there, and they are not "your" domain.
_CONSUMER = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
             "yahoo.com", "ymail.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
             "gmx.com", "mail.com", "zoho.com", "yandex.com"}


def normalize_domain(value: str) -> str | None:
    """A lowercase ASCII domain name, or None for anything that is not a plain public domain."""
    if not isinstance(value, str):
        return None
    d = value.strip().lower().rstrip(".")
    if not d or len(d) > 253 or not d.isascii():
        return None
    labels = d.split(".")
    if len(labels) < 2 or not all(_LABEL.match(x) for x in labels) or not _TLD.match(labels[-1]):
        return None
    if labels[-1] in _RESERVED or d in _CONSUMER or all(x.isdigit() for x in labels):
        return None
    return d


def email_domain_of(email: str) -> str | None:
    """The normalised domain part of an address (None if there isn't a usable one)."""
    return normalize_domain(email.rsplit("@", 1)[-1]) if isinstance(email, str) and "@" in email else None


class DnsError(Exception):
    """The lookup could not be completed (as opposed to: the record does not exist)."""


class DnsResolver(Protocol):
    def txt(self, name: str) -> list[str]:
        """TXT strings at `name`; an empty list if the name or record does not exist."""


class SystemDnsResolver:
    def __init__(self, timeout: float = 3.0):
        self._timeout = timeout

    def txt(self, name: str) -> list[str]:
        import dns.exception
        import dns.resolver
        r = dns.resolver.Resolver()
        r.lifetime = r.timeout = self._timeout
        try:
            answer = r.resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.DNSException, OSError):
            raise DnsError("dns_unavailable") from None
        return ["".join(part.decode("utf-8", "replace") for part in rr.strings) for rr in answer]


def instructions(d: m.VerifiedDomain) -> dict:
    return {"record_type": "TXT", "record_name": RECORD_PREFIX + d.domain,
            "record_value": VALUE_PREFIX + d.token}


def token_expires_at(d: m.VerifiedDomain) -> datetime | None:
    """When the token stops being accepted (None once the domain is verified: a verified domain is re-proven by the record, not the token's age)."""
    if d.status == "verified" or d.created_at is None:
        return None
    created = d.created_at if d.created_at.tzinfo else d.created_at.replace(tzinfo=timezone.utc)
    return created + TOKEN_TTL


def token_expired(d: m.VerifiedDomain, now: datetime | None = None) -> bool:
    exp = token_expires_at(d)
    return exp is not None and (now or m.now()) > exp


def new_token() -> str:
    return secrets.token_hex(24)


def record_present(dns: DnsResolver, d: m.VerifiedDomain) -> bool:
    want = (VALUE_PREFIX + d.token).encode()
    return any(hmac.compare_digest(rec.strip().strip('"').encode(), want)
               for rec in dns.txt(RECORD_PREFIX + d.domain))


def recheck_verified(db: Session, d: m.VerifiedDomain, dns: DnsResolver) -> bool:
    """For the daily job: is a verified domain still proven? A transient DNS failure keeps it
    verified (we only stop when the record is positively gone)."""
    try:
        present = record_present(dns, d)
    except DnsError:
        return True
    d.last_checked_at = m.now()
    if not present:
        d.status = "unverified"
        audit(db, d.tenant_id, "system", "domain.unverified", "domain", d.id, d.domain)
    db.commit()
    return present


def verified_domains(db: Session, tenant_id: int) -> list[m.VerifiedDomain]:
    return list(db.scalars(select(m.VerifiedDomain).where(
        m.VerifiedDomain.tenant_id == tenant_id, m.VerifiedDomain.status == "verified")))
