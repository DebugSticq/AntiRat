"""/dashboard: one-time login link to the admin dashboard (live sandbox runs, history, scans, audit)."""
from __future__ import annotations

from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands

from ..theme import GREY, e

if TYPE_CHECKING:
    from ..bot import AntiRatBot


class Admin(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    @app_commands.command(name="dashboard", description="Open the AntiRat admin dashboard (admins only)")
    @app_commands.default_permissions(administrator=True)
    @app_commands.guild_only()
    async def dashboard(self, interaction: discord.Interaction) -> None:
        d = self.bot.dashboard
        if d is None or not d.running:
            await interaction.response.send_message(f"{e('warn')} The dashboard is not enabled on this bot "
                                                    f"(`DASHBOARD_ENABLED=true` in the bot's .env).", ephemeral=True)
            return
        if d.role_of(interaction.user) is None:
            d.audit(str(interaction.user), "denied /dashboard", f"user id {interaction.user.id}")
            await interaction.response.send_message(f"{e('lock')} Only dashboard admins can open it "
                                                    f"(`DASHBOARD_ADMINS` / `DASHBOARD_MODERATORS`, default: the bot owner).", ephemeral=True)
            return
        url = d.create_login(interaction.user)
        em = discord.Embed(colour=GREY, title=f"{e('lock')}  Admin dashboard",
                           description="Your personal login link. It works **once** and only for **2 minutes**.\n"
                                       "-# Don't share it - whoever opens it first is signed in as you.")
        view = discord.ui.View()
        view.add_item(discord.ui.Button(label="Open dashboard", url=url, style=discord.ButtonStyle.link))
        await interaction.response.send_message(embed=em, view=view, ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Admin(bot))
