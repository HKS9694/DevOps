"""Bolt wiring. Request signatures are verified by Bolt using SLACK_SIGNING_SECRET."""
import os

from it_bot_core import crypto
from it_bot_core.bot import Bot
from it_bot_core.errors import BackendError, BackendUnavailable, WorkspaceNotRegistered
from it_bot_core.gateway import ChatGateway
from it_bot_core.message import MessageRef, msg
from slack_bolt import App
from slack_bolt.authorization import AuthorizeResult

from it_slack_bot.backend import SlackBackend
from it_slack_bot.gateway import APPROVE_ID, REJECT_ID, WebClientGateway


def make_gateway_factory(backend: SlackBackend):
    def gateway_for(team_id: str) -> ChatGateway:
        try:
            token = crypto.decrypt(backend.workspace_token_enc(team_id))
        except (BackendError, BackendUnavailable, crypto.CryptoError):
            raise WorkspaceNotRegistered(team_id) from None
        return WebClientGateway(token)
    return gateway_for


def create_app(bot: Bot, backend: SlackBackend, signing_secret: str | None = None) -> App:
    def authorize(enterprise_id, team_id, user_id):
        # Bolt needs a token per request; it comes from our DB (decrypted), never from env.
        try:
            token = crypto.decrypt(backend.workspace_token_enc(team_id))
        except (BackendError, BackendUnavailable, crypto.CryptoError):
            return None  # unknown workspace: Bolt rejects the request
        return AuthorizeResult(enterprise_id=enterprise_id, team_id=team_id, bot_token=token)

    app = App(signing_secret=signing_secret or os.environ["SLACK_SIGNING_SECRET"],
              authorize=authorize, token_verification_enabled=False,
              request_verification_enabled=True)

    @app.event("message")
    def on_message(event, body, request):
        if event.get("channel_type") != "im" or event.get("bot_id") or event.get("subtype"):
            return
        if request.headers.get("x-slack-retry-num"):  # Slack retry: don't create duplicates
            return
        team = body["team_id"]
        reply = bot.handle_text(team, event["user"], event.get("text", ""))
        try:
            bot.gateway_for(team).send(event["channel"], msg(reply))
        except Exception:  # noqa: BLE001 - never crash the listener; nothing sensitive to log
            pass

    @app.command("/it")
    def on_command(ack, command, body):
        team = body["team_id"]
        ack(bot.handle_text(team, command["user_id"], command.get("text", "")))

    def _decision(approve: bool):
        def handler(ack, body, action):
            ack()
            message = body.get("message", {})
            container = body.get("container", {})
            ref = MessageRef(container.get("channel_id") or body["channel"]["id"],
                             container.get("message_ts") or message.get("ts", ""),
                             message.get("text", "").split("\n")[0])  # the request line only
            bot.handle_decision(body["team"]["id"], body["user"]["id"], int(action["value"]),
                                approve, ref)
        return handler

    app.action(APPROVE_ID)(_decision(True))
    app.action(REJECT_ID)(_decision(False))
    return app
