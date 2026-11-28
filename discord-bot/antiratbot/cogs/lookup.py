"""/hash - blocklist lookup."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands

from .. import embeds
from ..theme import e

if TYPE_CHECKING:
    from ..bot import AntiRatBot

HEX = re.compile(r"^(?:[0-9a-f]{64}|[0-9a-f]{40})$")


class Lookup(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    @app_commands.command(name="hash", description="Look up a SHA-256 or SHA-1 on the blocklist and the reviewed list")
    @app_commands.describe(value="SHA-256 (64 hex characters) or SHA-1 (40)")
    async def hash_cmd(self, interaction: discord.Interaction, value: str) -> None:
        h = value.strip().lower()
        if not HEX.match(h):
            await interaction.response.send_message(
                f"{e('warn')} That is not a SHA-256 (64 hex characters) or SHA-1 (40).", ephemeral=True)
            return
        await interaction.response.defer(thinking=True)
        try:
            bl = await self.bot.scanner.blocklist()
        except Exception as ex:
            await interaction.followup.send(f"{e('warn')} Blocklist not available: {ex}")
            return
        note = bl.get(h)
        trusted = (await self.bot.scanner.trusted()).get(h)
        await interaction.followup.send(embed=embeds.hash_embed(h, note, self.bot.scanner.blocklist_rules,
                                                                self.bot.user, trusted))


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Lookup(bot))
