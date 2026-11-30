"""Verifies the token the Bot Framework service sends with every activity.

Rules (Bot Framework connector authentication): RS256 only (never taken from the token); issuer
`https://api.botframework.com`; audience is this bot's app id (or its api:// forms); signed with a
key from Microsoft's published key set (fixed URL, refetched when a key id is unknown, rate-limited);
not expired (5 minutes of clock leeway); and the token's `serviceurl` claim must equal the
activity's own serviceUrl, so a token for one service cannot be replayed against another.
Failures carry a short code only; tokens are never logged.
"""
import json
import threading
import time
from collections.abc import Callable
from typing import Protocol
from urllib.parse import urlsplit

import httpx
import jwt

ISSUER = "https://api.botframework.com"
JWKS_URL = "https://login.botframework.com/v1/.well-known/keys"
LEEWAY = 300
MAX_TOKEN_BYTES = 8192
JWKS_TTL = 3600.0
JWKS_MIN_REFETCH = 30.0


class AuthFailed(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class Jwks(Protocol):
    def key_for(self, kid: str) -> dict | None: ...


class HttpJwks:
    def __init__(self, url: str = JWKS_URL, client: httpx.Client | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self._url = url
        self._client = client or httpx.Client(timeout=5.0)
        self._clock = clock
        self._keys: dict[str, dict] = {}
        self._fetched = float("-inf")
        self._lock = threading.Lock()

    def _fetch(self) -> None:
        try:
            r = self._client.get(self._url)
            r.raise_for_status()
            keys = r.json()["keys"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            raise AuthFailed("jwks_unavailable") from None
        self._keys = {k["kid"]: k for k in keys
                      if isinstance(k, dict) and k.get("kty") == "RSA" and k.get("kid")}
        self._fetched = self._clock()

    def key_for(self, kid: str) -> dict | None:
        with self._lock:
            age = self._clock() - self._fetched
            if age > JWKS_TTL or (kid not in self._keys and age > JWKS_MIN_REFETCH):
                self._fetch()
            return self._keys.get(kid)


def _norm(url: str) -> str:
    try:
        u = urlsplit(url.strip())
        return f"{u.scheme.lower()}://{(u.hostname or '').lower()}{u.path.rstrip('/')}"
    except ValueError:
        return ""


def audiences(app_id: str) -> list[str]:
    return [app_id, f"api://{app_id}", f"api://botid-{app_id}"]


class TokenVerifier:
    def __init__(self, jwks: Jwks, issuer: str = ISSUER):
        self.jwks = jwks
        self.issuer = issuer

    def verify(self, authorization: str | None, app_id: str, service_url: str) -> dict:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthFailed("missing_token")
        token = token.strip()
        if len(token) > MAX_TOKEN_BYTES:
            raise AuthFailed("invalid_token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthFailed("invalid_token") from None
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str):
            raise AuthFailed("invalid_token")
        jwk = self.jwks.key_for(kid)
        if jwk is None:
            raise AuthFailed("invalid_token")
        try:
            key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
            claims = jwt.decode(token, key=key, algorithms=["RS256"], audience=audiences(app_id),
                                issuer=self.issuer, leeway=LEEWAY,
                                options={"require": ["exp", "iss", "aud"]})
        except (jwt.PyJWTError, ValueError):
            raise AuthFailed("invalid_token") from None
        claim = claims.get("serviceurl")
        if not isinstance(claim, str) or not _norm(claim) or _norm(claim) != _norm(service_url):
            raise AuthFailed("service_url_mismatch")
        return claims
