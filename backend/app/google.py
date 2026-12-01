"""Google Workspace provider over the Admin SDK Directory API.

Auth: a service account with domain-wide delegation, impersonating a configured admin. We sign the
JWT assertion ourselves (RS256, `cryptography`) and exchange it at Google's fixed token endpoint.

Security properties:
- Only admin.googleapis.com and oauth2.googleapis.com are contacted; the token URL is a constant
  (never taken from the stored service-account JSON or tenant input).
- Least privilege per operation: reads use only *.readonly scopes; a write scope is requested only
  for the write that needs it. Tokens are cached per scope set.
- Identifiers are validated before they are placed in URL paths; emails use a conservative pattern.
- Errors carry short reason codes only: no key material, tokens or response bodies.
- No password is ever set or read. Password resets point the user to Google's recovery page.
"""
import base64
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.integrations import Group, MfaSummary, ProviderError, ResetInstructions
from app.provider_http import HttpProvider, check_email, safe_code
from app.urls import is_public_https_url

DIRECTORY = "https://admin.googleapis.com/admin/directory/v1"
TOKEN_URL = "https://oauth2.googleapis.com/token"
DEFAULT_RECOVERY_URL = "https://accounts.google.com/signin/recovery"

_A = "https://www.googleapis.com/auth/admin.directory"
SCOPES_READ = f"{_A}.user.readonly {_A}.group.readonly {_A}.group.member.readonly"
SCOPE_WRITE_MEMBERS = f"{_A}.group.member"
SCOPE_WRITE_USERS = f"{_A}.user"
SCOPE_SECURITY = f"{_A}.user.security"   # sign-out (session revoke) and, read-only `tokens.list`, API Key Watch
ALL_SCOPES = (*SCOPES_READ.split(), SCOPE_WRITE_MEMBERS, SCOPE_WRITE_USERS, SCOPE_SECURITY)

MAX_PAGES = 10
MAX_USER_PAGES = 30
_SA_EMAIL = re.compile(r"^[A-Za-z0-9\-]{1,64}@[A-Za-z0-9\-]{1,64}\.iam\.gserviceaccount\.com$")
_GROUP_EMAIL_OR_ID = re.compile(r"^[A-Za-z0-9]{1,40}$")
_USER_ID = re.compile(r"^[A-Za-z0-9]{1,40}$")
_TOKEN_ERRORS = {"invalid_grant", "unauthorized_client", "invalid_scope", "access_denied",
                 "invalid_request", "invalid_client"}
_RATE_REASONS = {"ratelimitexceeded", "userratelimitexceeded"}


@dataclass(frozen=True)
class GoogleConfig:
    client_email: str
    private_key: str = field(repr=False)      # PEM; the most sensitive value we store
    admin_email: str = ""                     # delegated admin the service account impersonates
    recovery_url: str = DEFAULT_RECOVERY_URL

    def validate(self) -> None:
        if not _SA_EMAIL.match(self.client_email):
            raise ProviderError("invalid_config:client_email")
        try:
            check_email(self.admin_email)
        except ProviderError:
            raise ProviderError("invalid_config:admin_email") from None
        if not is_public_https_url(self.recovery_url):
            raise ProviderError("invalid_config:recovery_url")
        load_private_key(self.private_key)


def load_private_key(pem: str) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(pem.encode(), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ProviderError("invalid_config:private_key") from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ProviderError("invalid_config:private_key")
    return key


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class GoogleProvider(HttpProvider):
    ERROR_PREFIX = "google"

    def __init__(self, config: GoogleConfig, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic,
                 wall_clock: Callable[[], float] = time.time):
        config.validate()
        super().__init__(client, sleep, clock)
        self._cfg = config
        self._key = load_private_key(config.private_key)
        self._wall = wall_clock
        self._tokens: dict[str, tuple[str, float]] = {}  # scope set -> (token, expires)

    # ---- auth ------------------------------------------------------------------------------
    def _assertion(self, scope: str) -> str:
        now = int(self._wall())
        header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        claims = _b64(json.dumps({"iss": self._cfg.client_email, "sub": self._cfg.admin_email,
                                  "scope": scope, "aud": TOKEN_URL, "iat": now,
                                  "exp": now + 3600}).encode())
        signing_input = f"{header}.{claims}".encode()
        sig = self._key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{header}.{claims}.{_b64(sig)}"

    def _fetch_token(self, scope: str) -> str:
        try:
            r = self._client.post(TOKEN_URL, data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": self._assertion(scope)})
        except httpx.TimeoutException:
            raise ProviderError("auth_timeout") from None
        except httpx.HTTPError:
            raise ProviderError("auth_unreachable") from None
        if r.status_code != 200:
            try:
                code = str(r.json().get("error", ""))
            except (ValueError, AttributeError):
                code = ""
            code = code if code in _TOKEN_ERRORS else ""
            raise ProviderError("auth_failed" + (f":{code}" if code else ""))
        try:
            body = r.json()
            token = body["access_token"]
            ttl = max(60, int(body.get("expires_in", 3600)))
        except (ValueError, KeyError, TypeError):
            raise ProviderError("auth_failed") from None
        self._tokens[scope] = (token, self._clock() + ttl - 60)
        return token

    def _bearer(self, scope: str | None = None) -> str:
        scope = scope or SCOPES_READ
        cached = self._tokens.get(scope)
        if cached and self._clock() < cached[1]:
            return cached[0]
        return self._fetch_token(scope)

    def _drop_token(self, scope: str | None = None) -> None:
        self._tokens.pop(scope or SCOPES_READ, None)

    # ---- error hooks -----------------------------------------------------------------------
    @staticmethod
    def _reason(r: httpx.Response) -> str:
        try:
            err = r.json().get("error", {})
            errors = err.get("errors") or []
            return safe_code(errors[0].get("reason") if errors else err.get("status", ""))
        except (ValueError, AttributeError, IndexError, TypeError):
            return ""

    def _error_code(self, r: httpx.Response) -> str:
        return self._reason(r)

    def _is_throttle(self, r: httpx.Response) -> bool:
        if r.status_code in (429, 503):
            return True
        return r.status_code == 403 and self._reason(r).lower() in _RATE_REASONS

    # ---- helpers ---------------------------------------------------------------------------
    def _resolve_user(self, email: str) -> dict:
        email = check_email(email)
        r = self._request("GET", f"{DIRECTORY}/users/{quote(email, safe='@')}",
                          allow=(404,), scope=SCOPES_READ)
        if r.status_code == 404:
            raise ProviderError("user_not_found")
        user = r.json()
        if not _USER_ID.match(str(user.get("id", ""))):
            raise ProviderError("invalid_user_id")
        return user

    @staticmethod
    def _group_key(value: str) -> str:
        if isinstance(value, str) and (_GROUP_EMAIL_OR_ID.match(value) or _is_email(value)):
            return quote(value, safe="@")
        raise ProviderError("invalid_group_id")

    # ---- IdentityProvider ------------------------------------------------------------------
    def begin_password_reset(self, email: str) -> ResetInstructions:
        user = self._resolve_user(email)
        if user.get("suspended"):
            raise ProviderError("account_disabled")
        return ResetInstructions(self._cfg.recovery_url)

    def get_group(self, group_id: str) -> Group:
        key = self._group_key(group_id)
        r = self._request("GET", f"{DIRECTORY}/groups/{key}", allow=(404,), scope=SCOPES_READ)
        if r.status_code == 404:
            raise ProviderError("group_not_found")
        body = r.json()
        return Group(str(body["id"]), body.get("name") or body.get("email", ""))

    def list_user_groups(self, email: str) -> list[Group]:
        user = self._resolve_user(email)
        params: dict = {"userKey": user["id"], "maxResults": 200}
        groups: list[Group] = []
        for _ in range(MAX_PAGES):
            body = self._request("GET", f"{DIRECTORY}/groups", params=params,
                                 scope=SCOPES_READ).json()
            groups += [Group(str(g["id"]), g.get("name") or g.get("email", ""))
                       for g in body.get("groups", [])]
            token = body.get("nextPageToken")
            if not token:
                return groups
            params = {**params, "pageToken": token}
        raise ProviderError("too_many_pages")

    def mfa_summary(self) -> MfaSummary:
        """Counts of active users enrolled in 2-step verification (read-only user scope, only the two
        booleans are requested)."""
        params: dict = {"customer": "my_customer", "maxResults": 500, "fields": "nextPageToken,users(isEnrolledIn2Sv,suspended)"}
        enrolled = total = 0
        for _ in range(MAX_USER_PAGES):
            body = self._request("GET", f"{DIRECTORY}/users", params=params, scope=SCOPES_READ).json()
            for u in body.get("users", []):
                if u.get("suspended"):
                    continue
                total += 1
                enrolled += 1 if u.get("isEnrolledIn2Sv") is True else 0
            token = body.get("nextPageToken")
            if not token:
                return MfaSummary(enrolled, total)
            params = {**params, "pageToken": token}
        raise ProviderError("too_many_pages")

    def list_oauth_apps(self) -> list:
        """API Key Watch: third-party apps the company's users have authorised, one record per app with its scopes.
        Needs the admin.directory.user.security scope (Google offers no read-only variant); only `list` calls are made.
        Capped at MAX_USER_PAGES x 500 users."""
        from app.keys.privilege import google_privilege
        from app.keys.records import KeyRecord, mask
        apps: dict[str, dict] = {}
        params: dict = {"customer": "my_customer", "maxResults": 500, "fields": "nextPageToken,users(id,suspended)"}
        user_ids: list[str] = []
        for _ in range(MAX_USER_PAGES):
            body = self._request("GET", f"{DIRECTORY}/users", params=params, scope=SCOPES_READ).json()
            user_ids += [str(u["id"]) for u in body.get("users", []) if not u.get("suspended") and str(u.get("id", "")).isdigit()]
            token = body.get("nextPageToken")
            if not token:
                break
            params = {**params, "pageToken": token}
        else:
            raise ProviderError("too_many_pages")
        for uid in user_ids:
            body = self._request("GET", f"{DIRECTORY}/users/{uid}/tokens", scope=SCOPE_SECURITY, allow=(404,))
            if body.status_code == 404:
                continue
            for t in body.json().get("items", []):
                cid = str(t.get("clientId", ""))
                if not cid:
                    continue
                a = apps.setdefault(cid, {"name": str(t.get("displayText", ""))[:200], "scopes": set()})
                a["scopes"].update(str(x) for x in t.get("scopes", []))
        out = []
        for cid, a in apps.items():
            priv, detail = google_privilege(sorted(a["scopes"]))
            out.append(KeyRecord("google_apps", cid, mask(cid), a["name"], "oauth_app", None, None, priv, detail, True))
        return out

    def add_user_to_group(self, email: str, group_id: str) -> None:
        key = self._group_key(group_id)
        user = self._resolve_user(email)
        r = self._request("POST", f"{DIRECTORY}/groups/{key}/members", allow=(404, 409),
                          scope=SCOPE_WRITE_MEMBERS,
                          json={"email": user["primaryEmail"], "role": "MEMBER"})
        if r.status_code == 404:
            raise ProviderError("group_not_found")
        # 409 = already a member: the desired end state

    def remove_user_from_group(self, email: str, group_id: str) -> None:
        key = self._group_key(group_id)
        user = self._resolve_user(email)
        r = self._request("DELETE", f"{DIRECTORY}/groups/{key}/members/{user['id']}",
                          allow=(404,), scope=SCOPE_WRITE_MEMBERS)
        if r.status_code == 404:
            self.get_group(group_id)  # raises group_not_found; otherwise not a member = done

    def _set_suspended(self, email: str, suspended: bool) -> None:
        user = self._resolve_user(email)
        if suspended and (user.get("isAdmin") or user.get("isDelegatedAdmin")):
            raise ProviderError("target_is_admin")
        self._request("PATCH", f"{DIRECTORY}/users/{user['id']}", scope=SCOPE_WRITE_USERS,
                      json={"suspended": suspended})

    def disable_user(self, email: str) -> None:
        self._set_suspended(email, True)

    def enable_user(self, email: str) -> None:
        self._set_suspended(email, False)

    def revoke_sessions(self, email: str) -> None:
        """users.signOut: resets sign-in cookies and invalidates tokens (scope user.security)."""
        user = self._resolve_user(email)
        self._request("POST", f"{DIRECTORY}/users/{user['id']}/signOut", scope=SCOPE_SECURITY)


def _is_email(value: str) -> bool:
    try:
        check_email(value)
        return True
    except ProviderError:
        return False