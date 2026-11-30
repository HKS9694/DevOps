"""Client for the backend /bot API. Platform adapters subclass HttpBackendBase to map their own
field names; core only sees the neutral Backend interface (workspace, chat_user_id)."""
import os
from typing import Protocol

import httpx

from it_bot_core.errors import BackendError, BackendUnavailable


class Backend(Protocol):
    def create_ticket(self, workspace: str, email: str, chat_user_id: str, text: str) -> dict: ...
    def decide(self, workspace: str, email: str, chat_user_id: str, action_id: int,
               approve: bool) -> dict: ...
    def notifications(self) -> list[dict]:
        """Pending notifications; every item carries a `workspace` key."""
    def ack(self, notification_id: int, workspace: str, delivered: bool) -> None: ...


class HttpBackendBase:
    def __init__(self, base_url: str | None = None, token: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        self._client = httpx.Client(
            base_url=base_url or os.environ["BACKEND_URL"], timeout=10.0, transport=transport,
            headers={"X-Bot-Token": token or os.environ["BOT_SERVICE_TOKEN"]})

    def _call(self, method: str, path: str, **kw):
        try:
            r = self._client.request(method, path, **kw)
        except httpx.HTTPError:
            raise BackendUnavailable("backend unreachable") from None
        if r.status_code >= 500:
            raise BackendUnavailable(f"backend error {r.status_code}")
        if r.status_code >= 400:
            try:
                detail = str(r.json().get("detail", ""))
            except ValueError:
                detail = ""
            raise BackendError(r.status_code, detail)
        return r.json()
