"""Entry point. HTTP mode (signature-verified) in production; Socket Mode for local dev."""
import logging
import os
import threading
import time

from it_bot_core.bot import Bot

from it_slack_bot.app import create_app, make_gateway_factory
from it_slack_bot.backend import SlackBackend
from it_slack_bot.health import Heartbeat, make_server

POLL_SECONDS = 3


def _poll_forever(bot: Bot, heartbeat: Heartbeat) -> None:
    while True:
        try:
            bot.deliver_notifications()
        except Exception:  # noqa: BLE001
            logging.getLogger("slackbot").warning("poll failed")
        heartbeat.beat()           # the loop itself is alive even when the backend is down
        time.sleep(POLL_SECONDS)


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    backend = SlackBackend()
    bot = Bot(backend, make_gateway_factory(backend))
    app = create_app(bot, backend)
    heartbeat = Heartbeat()
    threading.Thread(target=_poll_forever, args=(bot, heartbeat), daemon=True).start()
    health_port = int(os.environ.get("HEALTH_PORT", "3001"))
    threading.Thread(target=make_server(heartbeat, health_port).serve_forever, daemon=True).start()
    if os.environ.get("SLACK_APP_TOKEN"):  # local dev only
        from slack_bolt.adapter.socket_mode import SocketModeHandler
        SocketModeHandler(app, os.environ["SLACK_APP_TOKEN"]).start()
    else:
        app.start(port=int(os.environ.get("PORT", "3000")))


if __name__ == "__main__":
    main()
