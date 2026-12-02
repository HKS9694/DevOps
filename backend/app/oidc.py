"""OIDC access-token verification for the dashboard (and any other browser client).

Security properties:
- RS256 only; the algorithm is pinned, never taken from the token (no `none`, no HS256 confusion).
- Issuer, audience, expiry and subject are mandatory; the signing key comes from the IdP's JWKS,
  whose URL is configuration only (never derived from a token or a request).
- A JWKS outage fails closed (503). Error codes are short strings; tokens are never logged.
"""
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

import httpx
import jwt

MAX_TOKEN_BYTES = 8192
JWKS_TTL = 600.0          # seconds a fetched key set is trusted
JWKS_MIN_REFETCH = 30.0   # an unknown kid triggers at most one refetch per this interval


class AuthError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    audience: str
    jwks_url: str
    roles_claim: str = "realm_access.roles"
    staff_role: str = "it-staff"
    owner_role: str = "platform-owner"

    @staticmethod
    def from_env() -> "OidcConfig | None":
        issuer, audience = os.environ.get("OIDC_ISSUER", ""), os.environ.get("OIDC_AUDIENCE", "")
        if not issuer or not audience:
            return None
        jwks = os.environ.get("OIDC_JWKS_URL") or issuer.rstrip("/") + "/protocol/openid-connect/certs"
        return OidcConfig(issuer, audience, jwks,
                          os.environ.get("OIDC_ROLES_CLAIM", "realm_access.roles"),
                          os.environ.get("OIDC_STAFF_ROLE", "it-staff"),
                          os.environ.get("OIDC_OWNER_ROLE", "platform-owner"))


@dataclass(frozen=True)
class Claims:
    issuer: str
    subject: str
    email: str
    email_verified: bool
    name: str
    roles: tuple[str, ...] = field(default_factory=tuple)
    auth_time: int | None = None


class JwksProvider(Protocol):
    def key_for(self, kid: str) -> dict | None:
        """The JWK for this key id, or None. Raises AuthError(503, ...) if keys are unavailable."""


class HttpJwks:
    def __init__(self, url: str, client: httpx.Client | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self._url = url
        self._client = client or httpx.Client(timeout=3.0)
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
            raise AuthError(503, "jwks_unavailable") from None
        self._keys = {k["kid"]: k for k in keys
                      if isinstance(k, dict) and k.get("kty") == "RSA" and k.get("kid")
                      and k.get("use", "sig") == "sig"}
        self._fetched = self._clock()

    def key_for(self, kid: str) -> dict | None:
        with self._lock:
            age = self._clock() - self._fetched
            if age > JWKS_TTL:
                self._fetch()
            elif kid not in self._keys and age > JWKS_MIN_REFETCH:
                self._fetch()                      # key rotation: look again, but rate-limited
            return self._keys.get(kid)


class Verifier:
    def __init__(self, config: OidcConfig, jwks: JwksProvider):
        self.config = config
        self.jwks = jwks

    def verify(self, token: str) -> Claims:
        cfg = self.config
        if not token or len(token) > MAX_TOKEN_BYTES:
            raise AuthError(401, "invalid_token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError(401, "invalid_token") from None
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str):
            raise AuthError(401, "invalid_token")
        jwk = self.jwks.key_for(kid)
        if jwk is None:
            raise AuthError(401, "invalid_token")
        try:
            key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
            data = jwt.decode(token, key=key, algorithms=["RS256"], audience=cfg.audience,
                              issuer=cfg.issuer, leeway=30,
                              options={"require": ["exp", "iss", "aud", "sub"]})
        except (jwt.PyJWTError, ValueError):
            raise AuthError(401, "invalid_token") from None
        roles: object = data
        for part in cfg.roles_claim.split("."):
            roles = roles.get(part) if isinstance(roles, dict) else None
        role_list = tuple(r for r in roles if isinstance(r, str)) if isinstance(roles, list) else ()
        auth_time = data.get("auth_time")
        return Claims(
            issuer=cfg.issuer, subject=str(data["sub"]),
            email=str(data.get("email", "")).strip().lower(),
            email_verified=data.get("email_verified") is True,
            name=str(data.get("name", ""))[:200], roles=role_list,
            auth_time=auth_time if isinstance(auth_time, int) else None)

    def is_staff(self, claims: Claims) -> bool:
        return self.config.staff_role in claims.roles

    def is_owner(self, claims: Claims) -> bool:
        """Has the platform-owner role. Not enough on its own: the email must also be in OWNER_EMAILS (see auth.py)."""
        return bool(self.config.owner_role) and self.config.owner_role in claims.roles
