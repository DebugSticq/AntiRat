"""Verification button, self-assignable ping roles."""
from __future__ import annotations

from typing import TYPE_CHECKING

import discord
from discord.ext import commands

from ..theme import GREEN, e

if TYPE_CHECKING:
    from ..bot import AntiRatBot


class Community(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    async def verify(self, interaction: discord.Interaction) -> None:
        member = interaction.user
        guild = interaction.guild
        role = self.bot.role(guild, "member") if guild else None
        if not isinstance(member, discord.Member) or role is None:
            await interaction.response.send_message("Verification is not set up yet.", ephemeral=True)
            return
        if role in member.roles:
            await interaction.response.send_message(f"{e('safe')} You are already verified.", ephemeral=True)
            return
        try:
            await member.add_roles(role, reason="Verified via button")
        except discord.HTTPException:
            await interaction.response.send_message(f"{e('warn')} I couldn't give you the role - please tell a "
                                                    f"moderator (my role must be above **{role.name}**).",
                                                    ephemeral=True)
            return
        scan = self.bot.channel(guild, "scan")
        em = discord.Embed(colour=GREEN, title=f"{e('safe')}  Welcome, {member.display_name}!",
                           description="You now have access to the server.\n\n"
                                       f"{e('scan')} Suspicious mod? {scan.mention if scan else '#scan-a-mod'}\n"
                                       f"{e('help')} Got ratted? `/hacked`\n{e('logo')} All commands: `/help`")
        await interaction.response.send_message(embed=em, ephemeral=True)
        general = self.bot.channel(guild, "general")
        if isinstance(general, discord.TextChannel):
            try:
                await general.send(f"👋 Welcome {member.mention}!", allowed_mentions=discord.AllowedMentions(users=True),
                                   silent=True)
            except discord.HTTPException:
                pass

    async def toggle_role(self, interaction: discord.Interaction, key: str) -> None:
        member = interaction.user
        role = self.bot.role(interaction.guild, key) if interaction.guild else None
        if not isinstance(member, discord.Member) or role is None:
            await interaction.response.send_message("This role is not set up yet.", ephemeral=True)
            return
        try:
            if role in member.roles:
                await member.remove_roles(role, reason="Self-assign")
                text = f"Removed **{role.name}**."
            else:
                await member.add_roles(role, reason="Self-assign")
                text = f"You now have **{role.name}**."
        except discord.HTTPException:
            text = f"{e('warn')} I couldn't change your roles - my role must be above **{role.name}**."
        await interaction.response.send_message(text, ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Community(bot))
