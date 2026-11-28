"""Starts the AntiRat Discord bot:  python bot.py"""
from __future__ import annotations

import logging
from pathlib import Path

from antiratbot.bot import AntiRatBot
from antiratbot.config import Config


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    logging.getLogger("discord.http").setLevel(logging.WARNING)
    cfg = Config.load(Path(__file__).resolve().parent)
    bot = AntiRatBot(cfg)
    bot.run(cfg.token, log_handler=None)


if __name__ == "__main__":
    main()
