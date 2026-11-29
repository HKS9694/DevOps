"""Microsoft 365 / Entra ID provider over Microsoft Graph (app-only, client credentials).

Security properties:
- Only fixed Microsoft hosts are ever contacted; no URL comes from tenant input. Paging links
  returned by Graph are followed only if they stay on the Graph host.
- All identifiers interpolated into URLs are validated first (GUIDs / domains); emails are sent as
  encoded query parameters, never concatenated into paths or filters unvalidated.
- Errors carry short reason codes only: no response bodies, tokens or secrets.
- No password is ever set or read. Password resets hand the user the tenant's SSPR portal URL.
"""
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from app.integrations import Group, ProviderError, ResetInstructions

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
SCOPE = "https://graph.microsoft.com/.default"
DEFAULT_SSPR_URL = "https://aka.ms/sspr"

MAX_RETRIES = 2
MAX_RETRY_WAIT = 20.0  # seconds; longer Retry-After values fail fast instead of blocking a request
MAX_PAGES = 10

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}$")  # excludes ' / ? # etc.
_SAFE_CODE = re.compile(r"[^A-Za-z0-9_]")


@dataclass(frozen=True)
class M365Config:
    directory_id: str
    client_id: str
    client_secret: str = field(repr=False)
    sspr_url: str = DEFAULT_SSPR_URL

    def validate(self) -> None:
        if not (_GUID.match(self.directory_id) or _DOMAIN.match(self.directory_id)):
            raise ProviderError("invalid_config:directory_id")
        if not _GUID.match(self.client_id):
            raise ProviderError("invalid_config:client_id")
        if not self.client_secret:
            raise ProviderError("invalid_config:client_secret")
        if not self.sspr_url.startswith("https://"):
            raise ProviderError("invalid_config:sspr_url")


def _check_guid(value: str, what: str) -> str:
    if not isinstance(value, str) or not _GUID.match(value):
        raise ProviderError(f"invalid_{what}")
    return value


def _check_email(value: str) -> str:
    if not isinstance(value, str) or not _EMAIL.match(value):
        raise ProviderError("invalid_email")
    return value


class M365Provider:
    def __init__(self, config: M365Config, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        config.validate()
        self._cfg = config
        self._client = client or httpx.Client(timeout=10.0)
        self._sleep = sleep
        self._clock = clock
        self._token: str | None = None
        self._token_expires = 0.0

    # ---- transport -------------------------------------------------------------------------
    def _fetch_token(self) -> str:
        try:
            r = self._client.post(
                f"{LOGIN}/{self._cfg.directory_id}/oauth2/v2.0/token",
                data={"client_id": self._cfg.client_id, "client_secret": self._cfg.client_secret,
                      "scope": SCOPE, "grant_type": "client_credentials"})
        except httpx.TimeoutException:
            raise ProviderError("auth_timeout") from None
        except httpx.HTTPError:
            raise ProviderError("auth_unreachable") from None
        if r.status_code != 200:
            raise ProviderError("auth_failed")
        try:
            body = r.json()
            self._token = body["access_token"]
            self._token_expires = self._clock() + max(60, int(body.get("expires_in", 3600))) - 60
        except (ValueError, KeyError, TypeError):
            raise ProviderError("auth_failed") from None
        return self._token

    def _bearer(self) -> str:
        if self._token and self._clock() < self._token_expires:
            return self._token
        return self._fetch_token()

    @staticmethod
    def _error_code(r: httpx.Response) -> str:
        try:
            code = str(r.json().get("error", {}).get("code", ""))
        except (ValueError, AttributeError):
            code = ""
        return _SAFE_CODE.sub("", code)[:60]

    @staticmethod
    def _retry_after(r: httpx.Response, attempt: int) -> float:
        try:
            return max(0.0, float(r.headers.get("Retry-After", "")))
        except ValueError:
            return float(2 ** attempt)  # 1s, 2s

    def _request(self, method: str, url: str, *, ok: tuple[int, ...] = (200, 204),
                 allow: tuple[int, ...] = (), **kw) -> httpx.Response:
        """Calls Graph. Returns the response for ok/allow statuses, else raises ProviderError."""
        refreshed = False
        attempt = 0
        while True:
            headers = {"Authorization": f"Bearer {self._bearer()}"}
            try:
                r = self._client.request(method, url, headers=headers, **kw)
            except httpx.TimeoutException:
                raise ProviderError("timeout") from None
            except httpx.HTTPError:
                raise ProviderError("unreachable") from None
            if r.status_code in ok or r.status_code in allow:
                return r
            if r.status_code == 401 and not refreshed:  # token expired/revoked early
                refreshed, self._token = True, None
                continue
            if r.status_code in (429, 503) and attempt < MAX_RETRIES:
                wait = self._retry_after(r, attempt)
                if wait > MAX_RETRY_WAIT:
                    raise ProviderError("throttled")
                self._sleep(wait)
                attempt += 1
                continue
            if r.status_code in (429, 503):
                raise ProviderError("throttled")
            code = self._error_code(r)
            raise ProviderError(f"graph_{r.status_code}" + (f":{code}" if code else ""))

    # ---- helpers ---------------------------------------------------------------------------
    def _resolve_user(self, email: str) -> dict:
        email = _check_email(email)
        r = self._request("GET", f"{GRAPH}/users", params={
            "$filter": f"userPrincipalName eq '{email}' or mail eq '{email}'",
            "$select": "id,accountEnabled,userPrincipalName"})
        users = r.json().get("value", [])
        if not users:
            raise ProviderError("user_not_found")
        if len(users) > 1:
            raise ProviderError("user_ambiguous")
        return users[0]

    # ---- IdentityProvider ------------------------------------------------------------------
    def begin_password_reset(self, email: str) -> ResetInstructions:
        user = self._resolve_user(email)
        if user.get("accountEnabled") is False:
            raise ProviderError("account_disabled")
        return ResetInstructions(self._cfg.sspr_url)

    def get_group(self, group_id: str) -> Group:
        gid = _check_guid(group_id, "group_id")
        r = self._request("GET", f"{GRAPH}/groups/{gid}", params={"$select": "id,displayName"},
                          allow=(404,))
        if r.status_code == 404:
            raise ProviderError("group_not_found")
        body = r.json()
        return Group(body["id"], body.get("displayName", ""))

    def list_user_groups(self, email: str) -> list[Group]:
        uid = _check_guid(self._resolve_user(email)["id"], "user_id")
        url: str | None = f"{GRAPH}/users/{uid}/memberOf/microsoft.graph.group"
        params: dict | None = {"$select": "id,displayName"}
        groups: list[Group] = []
        for _ in range(MAX_PAGES):
            body = self._request("GET", url, params=params).json()
            groups += [Group(g["id"], g.get("displayName", "")) for g in body.get("value", [])]
            url, params = body.get("@odata.nextLink"), None
            if not url:
                return groups
            if not url.startswith(GRAPH + "/"):  # never follow links off the Graph host
                raise ProviderError("invalid_paging_link")
        raise ProviderError("too_many_pages")

    def add_user_to_group(self, email: str, group_id: str) -> None:
        gid = _check_guid(group_id, "group_id")
        uid = _check_guid(self._resolve_user(email)["id"], "user_id")
        r = self._request("POST", f"{GRAPH}/groups/{gid}/members/$ref", allow=(400,),
                          json={"@odata.id": f"{GRAPH}/directoryObjects/{uid}"})
        if r.status_code == 400:
            try:
                msg = str(r.json().get("error", {}).get("message", "")).lower()
            except (ValueError, AttributeError):
                msg = ""
            if "already exist" not in msg:  # already a member = desired end state
                raise ProviderError("graph_400")

    def remove_user_from_group(self, email: str, group_id: str) -> None:
        gid = _check_guid(group_id, "group_id")
        uid = _check_guid(self._resolve_user(email)["id"], "user_id")
        r = self._request("DELETE", f"{GRAPH}/groups/{gid}/members/{uid}/$ref", allow=(404,))
        if r.status_code == 404:
            self.get_group(gid)  # raises group_not_found; otherwise not a member = desired state

    def _set_enabled(self, email: str, enabled: bool) -> None:
        uid = _check_guid(self._resolve_user(email)["id"], "user_id")
        self._request("PATCH", f"{GRAPH}/users/{uid}", json={"accountEnabled": enabled})

    def disable_user(self, email: str) -> None:
        self._set_enabled(email, False)

    def enable_user(self, email: str) -> None:
        self._set_enabled(email, True)
