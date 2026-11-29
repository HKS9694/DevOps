"""Client for the backend /bot API, behind an interface so tests use a fake."""
import os
from typing import Protocol

import httpx


class BackendError(Exception):
    def __init__(self, status: int, detail: str = ""):
        super().__init__(f"backend returned {status}")
        self.status = status
        self.detail = detail


class BackendUnavailable(Exception):
    pass


class Backend(Protocol):
    def workspace_token_enc(self, team_id: str) -> str: ...
    def create_ticket(self, team_id: str, email: str, slack_user_id: str, text: str) -> dict: ...
    def decide(self, team_id: str, email: str, slack_user_id: str, action_id: int,
               approve: bool) -> dict: ...
    def notifications(self) -> list[dict]: ...
    def ack(self, notification_id: int, team_id: str, delivered: bool) -> None: ...


class HttpBackend:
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

    def workspace_token_enc(self, team_id: str) -> str:
        return self._call("GET", f"/bot/workspaces/{team_id}")["bot_token_enc"]

    def create_ticket(self, team_id, email, slack_user_id, text):
        return self._call("POST", "/bot/tickets", json={
            "team_id": team_id, "email": email, "slack_user_id": slack_user_id, "text": text})

    def decide(self, team_id, email, slack_user_id, action_id, approve):
        return self._call("POST", f"/bot/actions/{action_id}/decision", json={
            "team_id": team_id, "email": email, "slack_user_id": slack_user_id,
            "approve": approve})

    def notifications(self):
        return self._call("GET", "/bot/notifications")

    def ack(self, notification_id, team_id, delivered):
        self._call("POST", f"/bot/notifications/{notification_id}/ack",
                   json={"team_id": team_id, "delivered": delivered})
