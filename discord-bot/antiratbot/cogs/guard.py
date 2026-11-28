"""Removes messages that leak tokens or webhook URLs (backup for AutoMod, also catches edits)."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

import discord
from discord.ext import commands

from .. import embeds
from ..theme import RED, e

if TYPE_CHECKING:
    from ..bot import AntiRatBot

PATTERNS = [
    ("Discord token", re.compile(r"\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b")),
    ("Discord webhook URL", re.compile(r"https?://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}")),
    ("session token (JWT)", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b")),
]

ADVICE = {
    "Discord token": "Change your Discord password now - that resets the token.",
    "Discord webhook URL": "Anyone can post to or delete this webhook. If it belongs to a rat, use `/report` "
                           "(or upload the jar to the scan channel) instead of posting the URL.",
    "session token (JWT)": "Sign out everywhere: account.microsoft.com → Security → Advanced security options.",
    "Telegram bot token": "Revoke it with @BotFather (/revoke).",
}


def find_leak(text: str) -> str | None:
    for name, rx in PATTERNS:
        if rx.search(text or ""):
            return name
    return None


class Guard(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    async def _check(self, message: discord.Message) -> None:
        if message.author.bot or not message.guild:
            return
        kind = find_leak(message.content)
        if not kind:
            return
        try:
            await message.delete()
        except discord.HTTPException:
            return
        self.bot.store.incr("stats", "leaks")
        em = discord.Embed(colour=RED, title=f"{e('token')}  Your message was removed",
                           description=f"It contained a **{kind}**. Never share these - they give full access.\n\n"
                                       f"**Do this now:** {ADVICE[kind]}")
        try:
            await message.author.send(embed=em)
        except discord.HTTPException:
            await message.channel.send(f"{message.author.mention} your message contained a **{kind}** and was "
                                       f"removed. {ADVICE[kind]}", delete_after=30)
        await self.bot.log_to(message.guild, "modlog", embeds.log_embed(
            f"{e('token')} Leak removed", f"{message.author.mention} posted a **{kind}** in "
                                          f"{message.channel.mention} (content not logged).", RED))

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        await self._check(message)

    @commands.Cog.listener()
    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        if before.content != after.content:
            await self._check(after)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Guard(bot))
