"""Outbound HTTP for alert destinations. The only place that talks to a customer-chosen address.

Before connecting: the address is re-checked (https, public host, vendor domain where one is required), the name is resolved,
and if ANY answer is a private, loopback, link-local or otherwise non-public IP the call is refused. The connection then goes to
the checked IP itself (with the real name for TLS), so a name cannot change its answer between the check and the call.
Redirects are never followed, the answer is read up to a small cap, and nothing from the answer is logged or stored.
"""
import socket
from dataclasses import dataclass
from typing import Protocol

import urllib3

from app.alerts import destinations as D
from app.alerts.model import SendError

MAX_BODY = 64 * 1024
TIMEOUT = 10.0


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""

    def json(self):
        import json
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except ValueError:
            return None


class Http(Protocol):
    def request(self, method: str, url: str, headers: dict[str, str], body: bytes, hosts: tuple[str, ...] = ()) -> Response: ...


def check_status(r: Response, ok: tuple[int, ...] = (200, 201, 202, 204)) -> Response:
    """Turn a vendor's HTTP status into one of our short reason codes."""
    s = r.status
    if s in ok:
        return r
    code = ("auth_failed" if s in (401, 403) else "not_found" if s in (404, 410) else "rate_limited" if s == 429
            else "server_error" if s >= 500 else "bad_request" if s in (400, 405, 409, 413, 415, 422) else "rejected")
    raise SendError(code)


class SafeHttp:
    def __init__(self, resolver=socket.getaddrinfo, pool_cls=urllib3.HTTPSConnectionPool, timeout: float = TIMEOUT):
        self._resolve, self._pool_cls, self._timeout = resolver, pool_cls, timeout

    def _ip(self, host: str) -> str:
        try:
            infos = self._resolve(host, 443, type=socket.SOCK_STREAM)
        except OSError:
            raise SendError("unreachable") from None
        ips = list(dict.fromkeys(i[4][0] for i in infos))
        if not ips or any(D.blocked_ip(ip) for ip in ips):
            raise SendError("blocked_host")
        return ips[0]

    def request(self, method: str, url: str, headers: dict[str, str], body: bytes, hosts: tuple[str, ...] = ()) -> Response:
        try:
            clean = D.check_url(url, "url", hosts)
        except D.DestinationError:
            raise SendError("bad_address") from None
        u = urllib3.util.parse_url(clean)
        host = (u.host or "").lower()
        ip = self._ip(host)
        pool = self._pool_cls(ip, port=443, server_hostname=host, assert_hostname=host, cert_reqs="CERT_REQUIRED",
                              timeout=urllib3.Timeout(connect=self._timeout, read=self._timeout), retries=False, maxsize=1)
        try:
            r = pool.request(method, u.request_uri, body=body, headers={**headers, "Host": host}, redirect=False, preload_content=False)
            try:
                data = r.read(MAX_BODY, decode_content=True)
            finally:
                r.release_conn()
            return Response(r.status, data)
        except (urllib3.exceptions.TimeoutError, TimeoutError):
            raise SendError("timeout") from None
        except Exception:                       # connection refused, TLS failure, reset, ...: one code, no detail
            raise SendError("unreachable") from None
        finally:
            pool.close()


class FakeHttp:
    """For tests: records requests, answers from a queue (default 200), can raise SendError."""

    def __init__(self):
        self.calls: list[dict] = []
        self.replies: list[Response | SendError] = []

    def request(self, method, url, headers, body, hosts=()):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body, "hosts": hosts})
        r = self.replies.pop(0) if self.replies else Response(200, b"ok")
        if isinstance(r, SendError):
            raise r
        return r
