"""Shared HTTP plumbing for identity providers (Microsoft Graph, Google Directory API).

One place for the security-sensitive parts: bounded retries honouring Retry-After, timeouts,
401 token refresh, and error mapping to short reason codes. Subclasses supply token handling and
how to read a provider's error code. Errors never contain tokens, secrets or response bodies.
"""
import re
import time
from collections.abc import Callable

import httpx

from app.integrations import ProviderError

MAX_RETRIES = 2
MAX_RETRY_WAIT = 20.0  # seconds; longer Retry-After values fail fast instead of blocking a request

# Emails go into URL paths/filters: allow only characters that cannot alter the request.
EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}$")
_SAFE_CODE = re.compile(r"[^A-Za-z0-9_]")


def safe_code(value: object, limit: int = 60) -> str:
    return _SAFE_CODE.sub("", str(value))[:limit]


def check_email(value: str) -> str:
    if not isinstance(value, str) or not EMAIL.match(value):
        raise ProviderError("invalid_email")
    return value


class HttpProvider:
    """Base class: subclasses implement _bearer/_drop_token/_error_code."""

    ERROR_PREFIX = "graph"  # failure codes look like "<prefix>_<http status>[:<provider code>]"

    def __init__(self, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self._client = client or httpx.Client(timeout=10.0)
        self._sleep = sleep
        self._clock = clock

    # hooks ---------------------------------------------------------------------------------
    def _bearer(self, scope: str | None) -> str:
        raise NotImplementedError

    def _drop_token(self, scope: str | None) -> None:
        raise NotImplementedError

    def _error_code(self, r: httpx.Response) -> str:
        return ""

    def _is_throttle(self, r: httpx.Response) -> bool:
        return r.status_code in (429, 503)

    # ---------------------------------------------------------------------------------------
    @staticmethod
    def _retry_after(r: httpx.Response, attempt: int) -> float:
        try:
            return max(0.0, float(r.headers.get("Retry-After", "")))
        except ValueError:
            return float(2 ** attempt)  # 1s, 2s

    def _request(self, method: str, url: str, *, ok: tuple[int, ...] = (200, 204),
                 allow: tuple[int, ...] = (), scope: str | None = None,
                 **kw) -> httpx.Response:
        """Returns the response for ok/allow statuses, else raises ProviderError."""
        refreshed = False
        attempt = 0
        while True:
            headers = {"Authorization": f"Bearer {self._bearer(scope)}"}
            try:
                r = self._client.request(method, url, headers=headers, **kw)
            except httpx.TimeoutException:
                raise ProviderError("timeout") from None
            except httpx.HTTPError:
                raise ProviderError("unreachable") from None
            if r.status_code in ok or r.status_code in allow:
                return r
            if r.status_code == 401 and not refreshed:  # token expired/revoked early
                refreshed = True
                self._drop_token(scope)
                continue
            if self._is_throttle(r):
                if attempt >= MAX_RETRIES:
                    raise ProviderError("throttled")
                wait = self._retry_after(r, attempt)
                if wait > MAX_RETRY_WAIT:
                    raise ProviderError("throttled")
                self._sleep(wait)
                attempt += 1
                continue
            code = self._error_code(r)
            raise ProviderError(f"{self.ERROR_PREFIX}_{r.status_code}" + (f":{code}" if code else ""))
