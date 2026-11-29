"""/report - rat reports as forum posts, reviewed by moderators; confirmed rats become GitHub issues."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import discord
from discord import app_commands
from discord.ext import commands

from .. import embeds
from ..antirat import ScanResult
from ..theme import GREEN, RED, YELLOW, clip, e
from ..views import ReportModal, review_view

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.report")

TAG = {"pending": "Pending review", "confirm": "Confirmed rat", "reject": "Clean / false alarm", "info": "Needs info"}


class Report(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    @app_commands.command(name="report", description="Report a rat mod - moderators review every report")
    @app_commands.describe(file="Optional: the jar (it is scanned, never shared)")
    @app_commands.checks.cooldown(2, 600.0, key=lambda i: i.user.id)
    @app_commands.guild_only()
    async def report_cmd(self, interaction: discord.Interaction, file: discord.Attachment | None = None) -> None:
        await interaction.response.send_modal(ReportModal(attachment=file))

    # ------------------------------------------------------------------------------------ submit
    async def submit(self, interaction: discord.Interaction, data: dict[str, Any],
                     attachment: discord.Attachment | None) -> None:
        guild = interaction.guild
        if guild is None:
            await interaction.response.send_message("Reports only work inside the server.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        scan: ScanResult | None = None
        if attachment is not None and attachment.filename.lower().endswith(".jar"):
            try:
                from .scan import scan_ctx
                scan, _ = await self.bot.get_cog("Scan").scan_attachment(  # type: ignore[union-attr]
                    attachment, scan_ctx(interaction.user, interaction.channel, "report"))
                data["sha256"] = data.get("sha256") or scan.sha256
            except Exception as ex:
                log.warning("report scan failed: %s", ex)

        forum = self.bot.channel_or_home(guild, "reports")
        em = embeds.report_embed(data, interaction.user, scan)
        extra = [embeds.scan_embed(scan, interaction.user, self.bot.user)] if scan else []
        view = review_view(interaction.user.id)
        title = clip(f"{data['mod']} · by {interaction.user.display_name}", 100)
        try:
            if isinstance(forum, discord.ForumChannel):
                tag = discord.utils.get(forum.available_tags, name=TAG["pending"])
                created = await forum.create_thread(name=title, embeds=[em, *extra], view=view,
                                                    applied_tags=[tag] if tag else [],
                                                    allowed_mentions=discord.AllowedMentions.none())
                link = created.thread.jump_url
            elif isinstance(forum, discord.TextChannel):
                msg = await forum.send(embeds=[em, *extra], view=view)
                thread = await msg.create_thread(name=title)
                link = thread.jump_url
            else:
                await interaction.followup.send(f"{e('warn')} The report channel is not set up yet (`/setup`)."
                                                + (f" Report it on the AntiRat Discord: {self.bot.cfg.community_invite}"
                                                   if self.bot.cfg.community_invite else ""), ephemeral=True)
                return
        except discord.HTTPException as ex:
            await interaction.followup.send(f"{e('warn')} Could not create the report: {ex.text}", ephemeral=True)
            return
        self.bot.store.incr("stats", "reports")
        if not self.bot.is_home(guild) and self.bot.cfg.community_invite:
            link += f"\n-# The report is in the AntiRat Discord: {self.bot.cfg.community_invite}"
        done = discord.Embed(colour=GREEN, title=f"{e('report')}  Thanks for the report!",
                             description=f"Moderators will review it: {link}\n\n"
                                         f"-# If the rat is confirmed, its hash goes on the blocklist and every "
                                         f"AntiRat install is protected.")
        await interaction.followup.send(embed=done, ephemeral=True)

    # ------------------------------------------------------------------------------------ review
    async def review(self, interaction: discord.Interaction, action: str, reporter_id: int) -> None:
        if not self.bot.is_staff(interaction.user):
            await interaction.response.send_message(f"{e('lock')} Only moderators can review reports.", ephemeral=True)
            return
        msg = interaction.message
        if msg is None or not msg.embeds:
            await interaction.response.send_message("Report message not found.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        report = msg.embeds[0]
        mod_name = (report.title or "").split(":", 1)[-1].strip()
        sha = next((f.value.strip("`") for f in report.fields if f.name == "SHA-256"), "")

        status = {"confirm": (RED, f"{e('danger')} **Confirmed rat** by {interaction.user.mention}"),
                  "reject": (GREEN, f"{e('safe')} **Clean / false alarm** - {interaction.user.mention}"),
                  "info": (YELLOW, f"{e('warn')} **More information needed** - {interaction.user.mention}")}[action]
        new = report.copy()
        new.colour = status[0]
        for i, f in enumerate(new.fields):
            if f.name == "Status":
                new.set_field_at(i, name="Status", value=status[1], inline=False)
        notes: list[str] = []
        if action == "confirm":
            notes.append(await self._github_issue(mod_name, sha, report, interaction.user))
            role = self.bot.role(guild, "rat_hunter") if guild else None
            member = guild.get_member(reporter_id) if guild else None
            if role and member and role not in member.roles:
                try:
                    await member.add_roles(role, reason="Confirmed rat report")
                    notes.append(f"{e('trophy')} {member.mention} is now a **{role.name}**")
                except discord.HTTPException:
                    pass
        keep_buttons = action == "info"
        await msg.edit(embeds=[new, *msg.embeds[1:]], view=review_view(reporter_id) if keep_buttons else None)

        thread = interaction.channel
        if isinstance(thread, discord.Thread):
            parent = thread.parent
            if isinstance(parent, discord.ForumChannel):
                tag = discord.utils.get(parent.available_tags, name=TAG[action])
                if tag:
                    try:
                        await thread.edit(applied_tags=[tag], archived=False)
                    except discord.HTTPException:
                        pass
            text = {"confirm": f"<@{reporter_id}> thank you - this mod is confirmed as a rat.",
                    "reject": f"<@{reporter_id}> thanks for checking - moderators rated this mod as clean.",
                    "info": f"<@{reporter_id}> could you add more details (download link, SHA-256, what happened)?"}
            await thread.send(text[action] + ("\n" + "\n".join(notes) if notes else ""),
                              allowed_mentions=discord.AllowedMentions(users=True))
            if action != "info":
                try:
                    await thread.edit(locked=action == "reject")
                except discord.HTTPException:
                    pass
        await self.bot.log_to(guild, "modlog", embeds.log_embed(
            f"{e('report')} Report reviewed", f"{interaction.user.mention}: **{TAG[action]}** - {mod_name}"
            + (f"\n`{sha}`" if sha else "") + ("\n" + "\n".join(notes) if notes else "")))
        await interaction.followup.send(f"Done: **{TAG[action]}**" + ("\n" + "\n".join(notes) if notes else ""),
                                        ephemeral=True)

    async def _github_issue(self, mod: str, sha: str, report: discord.Embed, moderator: discord.abc.User) -> str:
        cfg = self.bot.cfg
        if not cfg.github_token:
            return f"{e('warn')} No GitHub token configured - add the hash manually (label an issue `confirmed-rat`)."
        if not sha:
            return f"{e('warn')} No SHA-256 in the report - nothing to add to the blocklist."
        found = next((f.value for f in report.fields if f.name == "Where it was found"), "-")
        body = (f"Reported on Discord and confirmed by moderator **{moderator.display_name}**.\n\n"
                f"**Mod:** {mod}\n**Found at:** {found}\n**SHA-256:** {sha}\n\n"
                f"{(report.description or '')[:1500]}")
        api = f"https://api.github.com/repos/{cfg.github_repo}/issues"
        headers = {"Authorization": f"Bearer {cfg.github_token}", "Accept": "application/vnd.github+json"}
        session = self.bot.http_session
        assert session is not None
        try:
            async with session.post(api, json={"title": f"Rat report: {mod}"[:200], "body": body,
                                               "labels": ["mod-report"]}, headers=headers) as r:
                if r.status >= 300:
                    return f"{e('warn')} GitHub issue failed: HTTP {r.status}"
                issue = await r.json()
            # adding the label separately fires the "labeled" event that starts the rules-update workflow
            async with session.post(f"{api}/{issue['number']}/labels", json={"labels": ["confirmed-rat"]},
                                    headers=headers) as r:
                if r.status >= 300:
                    return f"{e('warn')} Issue {issue['html_url']} created, but labelling failed (HTTP {r.status})"
            return f"{e('safe')} GitHub issue: {issue['html_url']} - blocklist update starts automatically"
        except Exception as ex:
            return f"{e('warn')} GitHub issue failed: {ex}"


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Report(bot))
