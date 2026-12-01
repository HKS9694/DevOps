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

from app.integrations import Group, MfaSummary, ProviderError, ResetInstructions
from app.provider_http import HttpProvider, check_email, safe_code
from app.urls import is_public_https_url

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
SCOPE = "https://graph.microsoft.com/.default"
DEFAULT_SSPR_URL = "https://aka.ms/sspr"

MAX_PAGES = 10
MAX_USER_PAGES = 30

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")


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
        if not is_public_https_url(self.sspr_url):
            raise ProviderError("invalid_config:sspr_url")


def _parse_dt(value):
    from datetime import datetime, timezone
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _check_guid(value: str, what: str) -> str:
    if not isinstance(value, str) or not _GUID.match(value):
        raise ProviderError(f"invalid_{what}")
    return value



class M365Provider(HttpProvider):
    def __init__(self, config: M365Config, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        config.validate()
        super().__init__(client, sleep, clock)
        self._cfg = config
        self._token: str | None = None
        self._token_expires = 0.0

    # ---- auth / error hooks ----------------------------------------------------------------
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

    def _bearer(self, scope: str | None = None) -> str:
        if self._token and self._clock() < self._token_expires:
            return self._token
        return self._fetch_token()

    def _drop_token(self, scope: str | None = None) -> None:
        self._token = None

    def _error_code(self, r: httpx.Response) -> str:
        try:
            return safe_code(r.json().get("error", {}).get("code", ""))
        except (ValueError, AttributeError):
            return ""

    # ---- helpers ---------------------------------------------------------------------------
    def _resolve_user(self, email: str) -> dict:
        email = check_email(email)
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

    def mfa_summary(self) -> MfaSummary:
        """Counts of accounts registered for MFA from the authentication-methods registration report.
        Needs AuditLog.Read.All (application) and an Entra ID P1/P2 licence; only the boolean is selected."""
        url: str | None = f"{GRAPH}/reports/authenticationMethods/userRegistrationDetails"
        params: dict | None = {"$select": "isMfaRegistered", "$top": "999"}
        enrolled = total = 0
        for _ in range(MAX_USER_PAGES):
            body = self._request("GET", url, params=params).json()
            rows = body.get("value", [])
            total += len(rows)
            enrolled += sum(1 for r in rows if r.get("isMfaRegistered") is True)
            url, params = body.get("@odata.nextLink"), None
            if not url:
                return MfaSummary(enrolled, total)
            if not url.startswith(GRAPH + "/"):
                raise ProviderError("invalid_paging_link")
        raise ProviderError("too_many_pages")

    def list_app_credentials(self) -> list:
        """API Key Watch, read-only (Application.Read.All): the secrets and certificates registered on each app, with dates only.
        Graph never returns secret values here; we ask only for the fields we use."""
        from app.keys.privilege import m365_privilege
        from app.keys.records import KeyRecord, mask
        url: str | None = f"{GRAPH}/applications"
        params: dict | None = {"$select": "id,displayName,passwordCredentials,keyCredentials,requiredResourceAccess", "$top": "100"}
        out: list[KeyRecord] = []
        for _ in range(MAX_USER_PAGES):
            body = self._request("GET", url, params=params).json()
            for app in body.get("value", []):
                priv, detail = m365_privilege(app.get("requiredResourceAccess") or [])
                for c in (*(app.get("passwordCredentials") or []), *(app.get("keyCredentials") or [])):
                    kid = str(c.get("keyId", ""))
                    if not kid:
                        continue
                    out.append(KeyRecord("m365_apps", f"{app.get('id', '')}/{kid}", mask(kid), str(app.get("displayName", ""))[:200],
                                         "app_credential", _parse_dt(c.get("startDateTime")), None, priv, detail, True))
            url, params = body.get("@odata.nextLink"), None
            if not url:
                return out
            if not url.startswith(GRAPH + "/"):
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

    def revoke_sessions(self, email: str) -> None:
        """Invalidates the user's refresh tokens and session cookies (needs User.RevokeSessions.All)."""
        uid = _check_guid(self._resolve_user(email)["id"], "user_id")
        self._request("POST", f"{GRAPH}/users/{uid}/revokeSignInSessions", ok=(200, 204))
