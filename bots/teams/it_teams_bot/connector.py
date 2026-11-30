"""Outbound calls to the Bot Connector (send/update messages, read a chat member).

Security: the base URL is always a validated Teams service URL (checked before any request, and
before a token is even fetched); ids placed in paths are validated and percent-encoded; the app
secret lives only in the TokenProvider and never appears in errors, logs or repr. Errors carry a
short reason code, never a response body.
"""
import re
import threading
import time
from collections.abc import Callable
from urllib.parse import quote

import httpx

from it_teams_bot.service_urls import clean_service_url

LOGIN = "https://login.microsoftonline.com"
SCOPE = "https://api.botframework.com/.default"
MAX_RETRIES = 2
MAX_RETRY_WAIT = 20.0
_CONV = re.compile(r"^[A-Za-z0-9:._@\-+=]{1,256}$")
_ID = re.compile(r"^[A-Za-z0-9:._@\-+=|]{1,160}$")
_GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


class ConnectorError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class TokenProvider:
    """Client-credentials token for one customer's bot app (single-tenant)."""

    def __init__(self, app_id: str, app_secret: str, aad_tenant_id: str,
                 client: httpx.Client | None = None,
                 clock: Callable[[], float] = time.monotonic):
        if not _GUID.match(app_id) or not _GUID.match(aad_tenant_id) or not app_secret:
            raise ConnectorError("invalid_bot_config")
        self._app_id, self._secret, self._tenant = app_id, app_secret, aad_tenant_id
        self._client = client or httpx.Client(timeout=5.0)
        self._clock = clock
        self._token: str | None = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def __repr__(self) -> str:  # never show the secret
        return f"TokenProvider(app_id={self._app_id!r})"

    def invalidate(self) -> None:
        with self._lock:
            self._token = None

    def token(self) -> str:
        with self._lock:
            if self._token and self._clock() < self._expires:
                return self._token
            try:
                r = self._client.post(
                    f"{LOGIN}/{self._tenant}/oauth2/v2.0/token",
                    data={"grant_type": "client_credentials", "client_id": self._app_id,
                          "client_secret": self._secret, "scope": SCOPE})
            except httpx.TimeoutException:
                raise ConnectorError("auth_timeout") from None
            except httpx.HTTPError:
                raise ConnectorError("auth_unreachable") from None
            if r.status_code != 200:
                raise ConnectorError("auth_failed")
            try:
                body = r.json()
                self._token = body["access_token"]
                self._expires = self._clock() + max(60, int(body.get("expires_in", 3600))) - 60
            except (ValueError, KeyError, TypeError):
                raise ConnectorError("auth_failed") from None
            return self._token


class ConnectorClient:
    def __init__(self, tokens: TokenProvider, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        self._tokens = tokens
        self._client = client or httpx.Client(timeout=10.0)
        self._sleep = sleep

    # ---- plumbing
    @staticmethod
    def _base(service_url: str, conversation_id: str) -> str:
        svc = clean_service_url(service_url)
        if svc is None:
            raise ConnectorError("service_url_not_allowed")
        if not _CONV.match(conversation_id or ""):
            raise ConnectorError("invalid_reference")
        return f"{svc}/v3/conversations/{quote(conversation_id, safe='')}"

    def _request(self, method: str, url: str, **kw) -> httpx.Response:
        refreshed, attempt = False, 0
        while True:
            headers = {"Authorization": f"Bearer {self._tokens.token()}"}
            try:
                r = self._client.request(method, url, headers=headers, **kw)
            except httpx.TimeoutException:
                raise ConnectorError("timeout") from None
            except httpx.HTTPError:
                raise ConnectorError("unreachable") from None
            if r.status_code < 300:
                return r
            if r.status_code == 401 and not refreshed:
                refreshed = True
                self._tokens.invalidate()
                continue
            if r.status_code in (429, 503) and attempt < MAX_RETRIES:
                try:
                    wait = max(0.0, float(r.headers.get("Retry-After", "")))
                except ValueError:
                    wait = float(2 ** attempt)
                if wait > MAX_RETRY_WAIT:
                    raise ConnectorError("throttled")
                self._sleep(wait)
                attempt += 1
                continue
            raise ConnectorError("throttled" if r.status_code == 429 else f"http_{r.status_code}")

    # ---- operations
    def send_activity(self, service_url: str, conversation_id: str, activity: dict) -> str:
        r = self._request("POST", self._base(service_url, conversation_id) + "/activities",
                          json=activity)
        try:
            return str(r.json().get("id", ""))
        except ValueError:
            return ""

    def update_activity(self, service_url: str, conversation_id: str, activity_id: str,
                        activity: dict) -> None:
        if not _ID.match(activity_id or ""):
            raise ConnectorError("invalid_reference")
        self._request("PUT", f"{self._base(service_url, conversation_id)}/activities/"
                             f"{quote(activity_id, safe='')}", json={**activity, "id": activity_id})

    def get_member(self, service_url: str, conversation_id: str, member_id: str) -> dict:
        if not _ID.match(member_id or ""):
            raise ConnectorError("invalid_reference")
        r = self._request("GET", f"{self._base(service_url, conversation_id)}/members/"
                                 f"{quote(member_id, safe='')}")
        try:
            data = r.json()
        except ValueError:
            raise ConnectorError("invalid_response") from None
        return data if isinstance(data, dict) else {}
