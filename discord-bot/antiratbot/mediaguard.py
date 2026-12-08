"""Pictures taken from mods (mod icon, sandbox game screen) are posted by the bot. A rat could ship an explicit or
violent icon, or draw one on the game screen. Discord's content scanning flags such media, sometimes only after the
message is sent (as a message update). Watched messages are then edited to the same card without those pictures,
or deleted and posted again without them if the edit fails."""
from __future__ import annotations

import logging
import time
from typing import Any, Awaitable, Callable, Iterable

import discord

log = logging.getLogger("antirat.media")

CONTAINS_EXPLICIT = 1 << 4
CONTAINS_GORE = 1 << 6
CONTAINS_SELF_HARM = 1 << 7
FLAGGED = CONTAINS_EXPLICIT | CONTAINS_GORE | CONTAINS_SELF_HARM
WATCH_SECONDS = 15 * 60
MAX_WATCHED = 500

Rebuild = Callable[[], Awaitable[tuple[Any, list[discord.File]]]]


def _flags(item: Any) -> int:
    if isinstance(item, dict):
        return int(item.get("flags") or 0)
    flags = getattr(item, "flags", 0)
    return int(getattr(flags, "value", flags) or 0)


def flagged(attachments: Iterable[Any]) -> bool:
    return any(_flags(a) & FLAGGED for a in attachments or [])


class MediaGuard:
    def __init__(self, client: discord.Client) -> None:
        self.client = client
        self.watched: dict[int, tuple[float, int, Rebuild]] = {}  # message id -> (until, channel id, rebuild)
        self.fixed = 0

    async def watch(self, message: discord.Message | None, rebuild: Rebuild) -> None:
        """rebuild() returns (view, files) of the same card without media taken from the mod."""
        if message is None or not getattr(message, "attachments", None):
            return
        now = time.time()
        for mid in [m for m, (until, _, _) in self.watched.items() if until < now][:100]:
            self.watched.pop(mid, None)
        if len(self.watched) >= MAX_WATCHED:
            self.watched.pop(next(iter(self.watched)))
        self.watched[message.id] = (now + WATCH_SECONDS, message.channel.id, rebuild)
        if flagged(message.attachments):
            await self._fix(message.id)

    async def on_raw_edit(self, payload: discord.RawMessageUpdateEvent) -> None:
        if payload.message_id not in self.watched:
            return
        if flagged((payload.data or {}).get("attachments") or []):
            await self._fix(payload.message_id)

    async def _fix(self, message_id: int) -> None:
        entry = self.watched.pop(message_id, None)
        if entry is None:
            return
        _, channel_id, rebuild = entry
        channel = self.client.get_partial_messageable(channel_id)
        try:
            view, files = await rebuild()
        except Exception:
            log.exception("media guard: rebuild failed")
            return
        self.fixed += 1
        log.warning("Discord flagged media in message %s - removed the pictures", message_id)
        try:
            await channel.get_partial_message(message_id).edit(view=view, attachments=files)
            return
        except discord.HTTPException as ex:
            log.debug("media guard edit: %s", ex)
        try:
            await channel.get_partial_message(message_id).delete()
            await channel.send(view=view, files=files)
        except discord.HTTPException as ex:
            log.warning("media guard: could not replace message %s: %s", message_id, ex)
