"""Breach data behind an interface (CLAUDE.md rule 7: licensed/public APIs only).

What we keep about a breach is exactly: its name, its date and the *labels* of the data types it
exposed ("Passwords", "Email addresses"...). The `Breach` type has no field for anything else, and
the adapter copies only those three things out of a response, so passwords, hashes and the like can
never reach our database even if a provider sends them.
"""
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from typing import Protocol
from urllib.parse import quote

import httpx

from app.domains import normalize_domain

MAX_RETRIES = 2
MAX_RETRY_WAIT = 20.0
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\- ]{0,99}$")
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ,.'()/&+\-]{0,59}$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}$")
_ALIAS = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}$")
MAX_CLASSES = 40
MAX_ALIASES = 20_000
MAX_BREACHES_PER_ALIAS = 300


class BreachSourceError(Exception):
    """reason: auth | rate_limited | unavailable | timeout | invalid_response | invalid_input | not_found"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Breach:
    name: str
    date: str | None = None                       # ISO date
    data_classes: tuple[str, ...] = field(default_factory=tuple)


class BreachSource(Protocol):
    def lookup_email(self, email: str) -> list[Breach]:
        """Breaches that include this address (empty if none)."""

    def lookup_domain(self, domain: str) -> dict[str, list[str]]:
        """alias (the part before @) -> names of breaches, for a domain we have verified."""

    def breach_details(self, name: str) -> Breach:
        """Date and exposed data types for a named breach."""


def clean_breach(raw: object) -> Breach | None:
    """Copies the three whitelisted facts out of a provider's breach object, or None if unusable."""
    if not isinstance(raw, dict) or raw.get("IsFabricated") is True:
        return None
    name = raw.get("Name")
    if not isinstance(name, str) or not _NAME.match(name):
        return None
    d = raw.get("BreachDate")
    try:
        iso = date.fromisoformat(d).isoformat() if isinstance(d, str) else None
    except ValueError:
        iso = None
    classes = raw.get("DataClasses")
    labels = tuple(c for c in (classes if isinstance(classes, list) else [])
                   if isinstance(c, str) and _LABEL.match(c))[:MAX_CLASSES]
    return Breach(name=name, date=iso, data_classes=labels)


class HibpSource:
    """Have I Been Pwned API v3 (needs a paid API key; check the terms for your use). Written from
    HIBP's public documentation and not tested against the live service."""

    BASE = "https://haveibeenpwned.com/api/v3"

    def __init__(self, api_key: str, user_agent: str = "it-helpdesk-leak-alert",
                 client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        if not api_key:
            raise BreachSourceError("auth")
        self._headers = {"hibp-api-key": api_key, "user-agent": user_agent, "accept": "application/json"}
        self._client = client or httpx.Client(timeout=10.0)
        self._sleep = sleep
        self._details: dict[str, Breach] = {}      # breach metadata is public and rarely changes

    def __repr__(self) -> str:  # never show the key
        return "HibpSource()"

    def _get(self, path: str, params: dict | None = None) -> httpx.Response:
        attempt = 0
        while True:
            try:
                r = self._client.get(self.BASE + path, params=params, headers=self._headers)
            except httpx.TimeoutException:
                raise BreachSourceError("timeout") from None
            except httpx.HTTPError:
                raise BreachSourceError("unavailable") from None
            if r.status_code in (200, 404):
                return r
            if r.status_code in (401, 403):
                raise BreachSourceError("auth")
            if r.status_code == 429 and attempt < MAX_RETRIES:
                try:
                    wait = max(0.0, float(r.headers.get("retry-after", "")))
                except ValueError:
                    wait = float(2 ** attempt)
                if wait > MAX_RETRY_WAIT:
                    raise BreachSourceError("rate_limited")
                self._sleep(wait)
                attempt += 1
                continue
            raise BreachSourceError("rate_limited" if r.status_code == 429 else "unavailable")

    @staticmethod
    def _json(r: httpx.Response):
        try:
            return r.json()
        except ValueError:
            raise BreachSourceError("invalid_response") from None

    def lookup_email(self, email: str) -> list[Breach]:
        if not isinstance(email, str) or not _EMAIL.match(email):
            raise BreachSourceError("invalid_input")
        r = self._get(f"/breachedaccount/{quote(email, safe='')}", {"truncateResponse": "false"})
        if r.status_code == 404:
            return []
        data = self._json(r)
        if not isinstance(data, list):
            raise BreachSourceError("invalid_response")
        out = [b for b in (clean_breach(x) for x in data) if b]
        for b in out:
            self._details.setdefault(b.name, b)
        return out

    def lookup_domain(self, domain: str) -> dict[str, list[str]]:
        d = normalize_domain(domain)
        if d is None or d != domain:
            raise BreachSourceError("invalid_input")
        r = self._get(f"/breacheddomain/{d}")
        if r.status_code == 404:
            return {}
        data = self._json(r)
        if not isinstance(data, dict) or len(data) > MAX_ALIASES:
            raise BreachSourceError("invalid_response")
        out: dict[str, list[str]] = {}
        for alias, names in data.items():
            if isinstance(alias, str) and _ALIAS.match(alias) and isinstance(names, list):
                good = [n for n in names if isinstance(n, str) and _NAME.match(n)][:MAX_BREACHES_PER_ALIAS]
                if good:
                    out[alias.lower()] = good
        return out

    def breach_details(self, name: str) -> Breach:
        if not isinstance(name, str) or not _NAME.match(name):
            raise BreachSourceError("invalid_input")
        if name in self._details:
            return self._details[name]
        r = self._get(f"/breach/{quote(name, safe='')}")
        if r.status_code == 404:
            raise BreachSourceError("not_found")
        b = clean_breach(self._json(r))
        if b is None:
            raise BreachSourceError("invalid_response")
        self._details[name] = b
        return b
