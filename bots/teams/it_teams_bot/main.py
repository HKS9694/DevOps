"""Entry point: the messaging endpoint plus the notification poller (approvals, status updates)."""
import logging
import os
import threading
import time

import uvicorn
from it_bot_core.bot import Bot

from it_teams_bot.app import Registry, create_app, make_gateway_factory
from it_teams_bot.auth import HttpJwks, TokenVerifier
from it_teams_bot.backend import TeamsBackend

POLL_SECONDS = 3


def _poll_forever(bot: Bot) -> None:
    while True:
        try:
            bot.deliver_notifications()
        except Exception:  # noqa: BLE001
            logging.getLogger("teamsbot").warning("poll failed")
        time.sleep(POLL_SECONDS)


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    backend = TeamsBackend()
    registry = Registry(backend)
    bot = Bot(backend, make_gateway_factory(backend, registry))
    threading.Thread(target=_poll_forever, args=(bot,), daemon=True).start()
    app = create_app(backend, TokenVerifier(HttpJwks()), registry)
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "3978")), log_level="warning")


if __name__ == "__main__":
    main()
