"""/help, /about, /hacked, /download, /stats, /invite"""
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

    def _links(self, guild: discord.Guild | None = None) -> discord.ui.View:
        repo = self.bot.cfg.github_repo
        links = [("GitHub", f"https://github.com/{repo}", "logo"),
                 ("Download", f"https://github.com/{repo}/releases/latest", "update")]
        if self.bot.community_link(guild):
            links.append(("AntiRat Discord", self.bot.cfg.community_invite, "invite"))
        return link_view(*links)

    def _add_url(self) -> str | None:
        if not self.bot.cfg.public_mode or not self.bot.application_id:
            return None
        perms = discord.Permissions(view_channel=True, send_messages=True, send_messages_in_threads=True,
                                    embed_links=True, attach_files=True, read_message_history=True,
                                    manage_messages=True, use_external_emojis=True, add_reactions=True)
        return discord.utils.oauth_url(self.bot.application_id, permissions=perms,
                                       scopes=("bot", "applications.commands"))

    def _app_url(self) -> str | None:
        """Adds AntiRat to the user's own apps: /scan and "Scan with AntiRat" then work in DMs and on any server."""
        if not self.bot.cfg.public_mode or not self.bot.cfg.user_install or not self.bot.application_id:
            return None
        return (f"https://discord.com/oauth2/authorize?client_id={self.bot.application_id}"
                "&integration_type=1&scope=applications.commands")

    @app_commands.command(name="invite", description="Add the AntiRat bot to your server or join the AntiRat community")
    async def invite_cmd(self, interaction: discord.Interaction) -> None:
        add = self._add_url()
        community = self.bot.cfg.community_invite
        links = []
        if add:
            links.append(("Add to your server", add, "server"))
        app = self._app_url()
        if app:
            links.append(("Use it everywhere (your apps)", app, "scan"))
        if community:
            links.append(("Join AntiRat", community, "invite"))
        await interaction.response.send_message(embed=embeds.invite_embed(self.bot.user, add, community, app),
                                                view=link_view(*links) if links else discord.utils.MISSING,
                                                ephemeral=True)

    @app_commands.command(name="help", description="All AntiRat bot commands")
    async def help_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(embed=embeds.help_embed(self.bot.user, self.bot.sandbox.enabled),
                                                ephemeral=True)

    @app_commands.command(name="about", description="What AntiRat is and how it protects you")
    async def about_cmd(self, interaction: discord.Interaction) -> None:
        sc = self.bot.scanner
        await interaction.response.send_message(
            embed=embeds.about_embed(self.bot.user, self.bot.cfg.github_repo, sc.installed_version,
                                     sc.blocklist_rules, self.bot.sandbox.enabled), view=self._links(interaction.guild))

    @app_commands.command(name="hacked", description="Step-by-step guide if you ran a rat")
    @app_commands.describe(private="Only you can see the guide")
    async def hacked_cmd(self, interaction: discord.Interaction, private: bool = False) -> None:
        await interaction.response.send_message(embed=embeds.hacked_embed(self.bot.user), view=HelpTicketView(),
                                                ephemeral=private)

    @app_commands.command(name="download", description="Official AntiRat download")
    async def download_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(
            embed=embeds.download_embed(self.bot.user, self.bot.cfg.github_repo, self.bot.scanner.installed_version),
            view=self._links(interaction.guild))

    @app_commands.command(name="stats", description="How many jars this bot has checked")
    async def stats_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(embed=embeds.stats_embed(self.bot.store.get("stats", default={}),
                                                                         self.bot.user))


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Info(bot))
