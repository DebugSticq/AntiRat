"""Verification button, self-assignable ping roles."""
from __future__ import annotations

from typing import TYPE_CHECKING

import discord
from discord.ext import commands

from .. import embeds
from ..embeds import HACKED_STEPS
from ..theme import GREEN, RED, e
from ..views import checklist_view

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

    # ------------------------------------------------------------------------------- help tickets
    async def open_ticket(self, interaction: discord.Interaction) -> None:
        guild, user = interaction.guild, interaction.user
        channel = self.bot.channel(guild, "ratted") if guild else None
        if not isinstance(channel, discord.TextChannel) or not isinstance(user, discord.Member):
            await interaction.response.send_message("Help threads are not set up yet (`/setup`).", ephemeral=True)
            return
        old_id = self.bot.store.get("tickets", str(guild.id), str(user.id))
        old = guild.get_thread(old_id) if old_id else None
        if old is not None and not old.archived:
            await interaction.response.send_message(f"{e('ticket')} You already have an open help thread: {old.mention}",
                                                    ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            thread = await channel.create_thread(name=f"help · {user.display_name}"[:90],
                                                 type=discord.ChannelType.private_thread, invitable=False,
                                                 auto_archive_duration=4320, reason="AntiRat help ticket")
            await thread.add_user(user)
        except discord.HTTPException as ex:
            await interaction.followup.send(f"{e('warn')} Could not open a private thread: {ex.text}", ephemeral=True)
            return
        mod = self.bot.role(guild, "moderator")
        await thread.send(content=f"{user.mention}" + (f" {mod.mention}" if mod else ""),
                          embed=embeds.ticket_embed(user, set()), view=checklist_view(len(HACKED_STEPS)),
                          allowed_mentions=discord.AllowedMentions(users=True, roles=[mod] if mod else []))
        self.bot.store.set("tickets", str(guild.id), str(user.id), value=thread.id)
        self.bot.store.incr("stats", "tickets")
        await interaction.followup.send(f"{e('ticket')} Your private help thread: {thread.mention}", ephemeral=True)
        await self.bot.log_to(guild, "modlog", embeds.log_embed(f"{e('ticket')} Help thread opened",
                                                                 f"{user.mention} → {thread.mention}", RED))

    def _may_use(self, interaction: discord.Interaction) -> bool:
        thread = interaction.channel
        if self.bot.is_staff(interaction.user):
            return True
        owner = self.bot.store.get("tickets", str(interaction.guild_id), str(interaction.user.id))
        return isinstance(thread, discord.Thread) and owner == thread.id

    async def toggle_step(self, interaction: discord.Interaction, step: int) -> None:
        msg = interaction.message
        if msg is None or not msg.embeds or not self._may_use(interaction):
            await interaction.response.send_message("Only the person who opened this thread (or staff) can tick steps.",
                                                    ephemeral=True)
            return
        done = embeds.done_steps(msg.embeds[0])
        done ^= {step}
        title = msg.embeds[0].title or ""
        name = title.split(" for ", 1)[-1] if " for " in title else interaction.user.display_name
        em = embeds.ticket_embed(interaction.user, done)
        em.title = title or em.title
        if len(done) == len(HACKED_STEPS):
            em.colour = GREEN
            em.set_footer(text=f"All {len(done)} steps done - well done, {name}!")
        await interaction.response.edit_message(embed=em, view=checklist_view(len(HACKED_STEPS), done))

    async def close_ticket(self, interaction: discord.Interaction) -> None:
        thread = interaction.channel
        if not isinstance(thread, discord.Thread) or not self._may_use(interaction):
            await interaction.response.send_message("Only the person who opened this thread (or staff) can close it.",
                                                    ephemeral=True)
            return
        await interaction.response.send_message(f"{e('lock')} Closed by {interaction.user.mention}. "
                                                f"Stay safe - and `/report` the mod if you haven't yet.")
        tickets = self.bot.store.get("tickets", str(interaction.guild_id), default={}) or {}
        for uid, tid in list(tickets.items()):
            if tid == thread.id:
                self.bot.store.set("tickets", str(interaction.guild_id), uid, value=None)
        try:
            await thread.edit(archived=True, locked=True)
        except discord.HTTPException:
            pass


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Community(bot))
