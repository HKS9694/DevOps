"""Slack flavour of the backend client: maps core's neutral names to the /bot API's field names."""
from it_bot_core.backend import HttpBackendBase


class SlackBackend(HttpBackendBase):
    def workspace_token_enc(self, team_id: str) -> str:
        return self._call("GET", f"/bot/workspaces/{team_id}")["bot_token_enc"]

    def create_ticket(self, workspace, email, chat_user_id, text):
        return self._call("POST", "/bot/tickets", json={
            "team_id": workspace, "email": email, "slack_user_id": chat_user_id, "text": text})

    def decide(self, workspace, email, chat_user_id, action_id, approve):
        return self._call("POST", f"/bot/actions/{action_id}/decision", json={
            "team_id": workspace, "email": email, "slack_user_id": chat_user_id,
            "approve": approve})

    def notifications(self):
        return [{**n, "workspace": n["team_id"]} for n in self._call("GET", "/bot/notifications")]

    def ack(self, notification_id, workspace, delivered):
        self._call("POST", f"/bot/notifications/{notification_id}/ack",
                   json={"team_id": workspace, "delivered": delivered})
