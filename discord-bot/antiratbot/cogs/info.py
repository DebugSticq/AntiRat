"""/help, /about, /hacked, /download, /stats"""
from __future__ import annotations

from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands

from .. import embeds
from ..views import HelpTicketView, link_view

if TYPE_CHECKING:
    from ..bot import AntiRatBot


class Info(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    def _links(self) -> discord.ui.View:
        repo = self.bot.cfg.github_repo
        return link_view(("GitHub", f"https://github.com/{repo}", "logo"),
                         ("Download", f"https://github.com/{repo}/releases/latest", "update"))

    @app_commands.command(name="help", description="All AntiRat bot commands")
    async def help_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(embed=embeds.help_embed(self.bot.user, self.bot.sandbox.enabled),
                                                ephemeral=True)

    @app_commands.command(name="about", description="What AntiRat is and how it protects you")
    async def about_cmd(self, interaction: discord.Interaction) -> None:
        sc = self.bot.scanner
        await interaction.response.send_message(
            embed=embeds.about_embed(self.bot.user, self.bot.cfg.github_repo, sc.installed_version,
                                     sc.blocklist_rules, self.bot.sandbox.enabled), view=self._links())

    @app_commands.command(name="hacked", description="Step-by-step guide if you ran a rat")
    @app_commands.describe(private="Only you can see the guide")
    async def hacked_cmd(self, interaction: discord.Interaction, private: bool = False) -> None:
        await interaction.response.send_message(embed=embeds.hacked_embed(self.bot.user), view=HelpTicketView(),
                                                ephemeral=private)

    @app_commands.command(name="download", description="Official AntiRat download")
    async def download_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(
            embed=embeds.download_embed(self.bot.user, self.bot.cfg.github_repo, self.bot.scanner.installed_version),
            view=self._links())

    @app_commands.command(name="stats", description="How many jars this bot has checked")
    async def stats_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(embed=embeds.stats_embed(self.bot.store.get("stats", default={}),
                                                                         self.bot.user))


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Info(bot))
