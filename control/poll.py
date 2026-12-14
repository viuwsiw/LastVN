"""Dedicated Telegram worker. Do not start the old poller with the same token."""

import os
import sys
import time
from functools import partial
from pathlib import Path

from adapters import Bot
from auth import Denied

sys.path.append(str(Path(__file__).resolve().parents[1] / "portal"))
from telegram_bot import call


def cycle(bot, offset):
    updates = bot.send(
        "getUpdates",
        offset=offset,
        timeout=5,
        allowed_updates=["message", "callback_query"],
    )
    for update in updates:
        offset = update["update_id"] + 1
        try:
            bot.handle(update)
        except (OSError, ValueError, RuntimeError, KeyError, Denied):
            print("Telegram update failed", file=sys.stderr)
    return offset


def poll(send):
    bot = Bot(send)
    offset = 0
    while True:
        try:
            offset = cycle(bot, offset)
            bot.deliver()
        except (OSError, ValueError, RuntimeError, KeyError, Denied):
            print("Telegram temporarily unavailable", file=sys.stderr)
            time.sleep(5)


if __name__ == "__main__":
    token = (
        (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "bot.token").read_text().strip()
    )
    if not token:
        sys.exit("Missing bot credential")
    poll(partial(call, token))
