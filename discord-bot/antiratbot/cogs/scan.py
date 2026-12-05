"""/scan, /sandbox and the automatic scan of every uploaded jar."""
from __future__ import annotations

import logging
import os
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands, tasks

from .. import embeds, i18n
from ..antirat import ScanResult, sha256_file
from ..sandbox import Job, SandboxReport
from ..theme import RED, e
from ..views import scan_view

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.scan")

JAR_SUFFIXES = (".jar", ".jar.disabled")
KEEP_UPLOADS = 2 * 3600


def is_jar(att: discord.Attachment) -> bool:
    return att.filename.lower().endswith(JAR_SUFFIXES)


def scan_ctx(user: discord.abc.User | None, where: discord.abc.Messageable | discord.Guild | None, source: str) -> dict:
    """Who scanned what where - stored in the scan history (dashboard) and passed to the sandbox worker."""
    guild = where if isinstance(where, discord.Guild) else getattr(where, "guild", None)
    return {"source": source, "user": str(user) if user else "", "user_id": user.id if user else "",
            "guild": guild.name if guild else "DM", "guild_id": guild.id if guild else "",
            "channel": getattr(where, "name", "") if not isinstance(where, discord.Guild) else ""}


class Scan(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        self.cleanup.start()
        bot.sandbox.handler = self

    def cog_unload(self) -> None:
        self.cleanup.cancel()

    # ------------------------------------------------------------------------------- shared logic
    async def fetch(self, att: discord.Attachment) -> Path:
        """Stores the upload as uploads/<sha256>.jar (kept 2 h for the sandbox button)."""
        if att.size > self.bot.cfg.max_jar_bytes:
            raise ValueError(f"File too large ({att.size // 1048576} MB, limit {self.bot.cfg.max_jar_mb} MB).")
        tmp = self.bot.uploads / f"{uuid.uuid4().hex}.part"
        await att.save(tmp)
        sha = sha256_file(tmp)
        final = self.bot.uploads / f"{sha}.jar"
        os.replace(tmp, final)
        os.utime(final)
        # remember the original file name for the "Run in sandbox" button (the file itself is named by hash)
        self.store_name(sha, att.filename)
        return final

    def original_name(self, sha: str) -> str:
        try:
            return (self.bot.uploads / f"{sha}.name").read_text(encoding="utf-8").strip() or f"{sha[:12]}….jar"
        except OSError:
            return f"{sha[:12]}….jar"

    async def scan_attachment(self, att: discord.Attachment, ctx: dict | None = None) -> tuple[ScanResult, Path]:
        path = await self.fetch(att)
        return await self.scan_file(path, att.filename, ctx), path

    async def scan_file(self, path: Path, filename: str, ctx: dict | None = None) -> ScanResult:
        """Static scan + VirusTotal hash lookup + statistics (used for uploads and links)."""
        result = await self.bot.scanner.scan(path)
        result.file = filename
        if self.bot.virustotal.enabled and self.bot.http_session:
            result.extra["vt"] = await self.bot.virustotal.lookup(self.bot.http_session, result.sha256)
        s = self.bot.store
        s.incr("stats", "scans")
        if result.verdict == "rat":
            s.incr("stats", "rats")
        elif result.verdict == "suspicious":
            s.incr("stats", "suspicious")
        try:
            self.bot.scanlog.record(result, ctx)
        except OSError as ex:
            log.warning("scan history not written: %s", ex)
        return result

    def store_name(self, sha: str, name: str) -> None:
        (self.bot.uploads / f"{sha}.name").write_text(os.path.basename(name)[:120], encoding="utf-8")

    def answers_in(self, message: discord.Message) -> bool:
        """Reply to every jar here? In the scan channel - or anywhere in servers without the AntiRat layout
        (public mode), so the bot works there without /setup. Elsewhere it only steps in for dangerous files."""
        if message.guild is None:
            return False
        scan_channel = self.bot.store.channel_id(message.guild.id, "scan")
        if scan_channel:
            return message.channel.id == scan_channel
        return self.bot.cfg.public_mode and not self.bot.is_home(message.guild)

    def dangerous(self, r: ScanResult) -> bool:
        return r.blocklisted or r.score >= r.threshold * 2

    def wants_sandbox(self, r: ScanResult) -> bool:
        # the exact file published on Modrinth: no automatic run (still possible with /sandbox or the button)
        official = r.modrinth == "verified" and os.environ.get("SANDBOX_SKIP_OFFICIAL", "1") == "1"
        return (self.bot.sandbox.enabled and self.bot.cfg.sandbox_auto and not r.blocklisted and not official
                and r.verdict == "suspicious" and r.loader in ("fabric", "quilt", ""))

    # --------------------------------------------------------------------------------- commands
    @app_commands.command(name="scan", description="Check a mod jar for rats")
    @app_commands.describe(file="The .jar file to check", private="Only you can see the result")
    @app_commands.checks.cooldown(3, 60.0, key=lambda i: i.user.id)
    async def scan_cmd(self, interaction: discord.Interaction, file: discord.Attachment, private: bool = False) -> None:
        if not is_jar(file):
            await interaction.response.send_message(f"{e('warn')} Please attach a `.jar` file.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=private, thinking=True)
        try:
            result, path = await self.scan_attachment(file, scan_ctx(interaction.user, interaction.channel, "/scan"))
        except Exception as ex:
            await interaction.followup.send(embed=embeds.scan_error_embed(file.filename, str(ex)), ephemeral=private)
            return
        auto = self.wants_sandbox(result) and not private  # private results can't receive a late report
        note = f"{e('queue')} Queued automatically - the report follows below." if auto else ""
        msg = await interaction.followup.send(
            embed=i18n.localize(embeds.scan_embed(result, interaction.user, self.bot.user, note),
                                i18n.lang_of(self.bot, interaction.guild)),
            view=scan_view(result.sha256, self.bot.sandbox.enabled and not auto,
                           community=self.bot.community_link(interaction.guild)), ephemeral=private, wait=True)
        if auto:
            await self.enqueue(path, result.name or file.filename, interaction.user, msg.channel, reply_to=msg,
                               source="/scan (auto)")
        if self.dangerous(result) and interaction.guild:
            await self.bot.log_to(interaction.guild, "modlog", embeds.log_embed(
                f"{e('danger')} Dangerous jar scanned", f"{interaction.user.mention} scanned **{file.filename}** "
                f"({result.score} pts) in {interaction.channel.mention if interaction.channel else '?'}\n"
                f"`{result.sha256}`", RED))

    @app_commands.command(name="sandbox", description="Run a mod in the isolated, offline Minecraft sandbox")
    @app_commands.describe(file="The .jar file (Fabric, Minecraft 26.3)")
    async def sandbox_cmd(self, interaction: discord.Interaction, file: discord.Attachment) -> None:
        if not self.bot.sandbox.enabled:
            await interaction.response.send_message(f"{e('warn')} The sandbox is not enabled on this bot.",
                                                    ephemeral=True)
            return
        if not is_jar(file):
            await interaction.response.send_message(f"{e('warn')} Please attach a `.jar` file.", ephemeral=True)
            return
        ok, wait = self.bot.sandbox.allowed(interaction.user.id, self.bot.is_staff(interaction.user))
        if not ok:
            await interaction.response.send_message(
                f"{e('queue')} Sandbox limit reached - try again in {wait // 60 + 1} min.", ephemeral=True)
            return
        await interaction.response.defer(thinking=True)
        try:
            path = await self.fetch(file)
        except Exception as ex:
            await interaction.followup.send(embed=embeds.scan_error_embed(file.filename, str(ex)))
            return
        msg = await interaction.followup.send(embed=embeds.sandbox_queued_embed(file.filename,
                                                                                self.bot.sandbox.position() + 1),
                                              wait=True)
        await self.enqueue(path, file.filename, interaction.user, msg.channel, status=msg, source="/sandbox")

    async def sandbox_button(self, interaction: discord.Interaction, sha: str) -> None:
        if not self.bot.sandbox.enabled:
            await interaction.response.send_message(f"{e('warn')} The sandbox is not enabled.", ephemeral=True)
            return
        path = self.bot.uploads / f"{sha}.jar"
        if not path.is_file():
            await interaction.response.send_message(f"{e('queue')} The file expired - please upload it again.",
                                                    ephemeral=True)
            return
        ok, wait = self.bot.sandbox.allowed(interaction.user.id, self.bot.is_staff(interaction.user))
        if not ok:
            await interaction.response.send_message(
                f"{e('queue')} Sandbox limit reached - try again in {wait // 60 + 1} min.", ephemeral=True)
            return
        name = self.original_name(sha)
        await interaction.response.send_message(embed=embeds.sandbox_queued_embed(name,
                                                                                  self.bot.sandbox.position() + 1))
        status = await interaction.original_response()
        await self.enqueue(path, name, interaction.user, status.channel, status=status, source="button")

    # ---------------------------------------------------------------------------------- sandbox
    async def enqueue(self, path: Path, display: str, user: discord.abc.User, channel, *, status=None,
                      reply_to: discord.Message | None = None, source: str = "", fresh: bool = False) -> Job:
        """Queues a sandbox run. The job only keeps ids, so it survives a restart and its message can still be
        updated hours later (interaction tokens expire after 15 minutes, channel messages do not)."""
        guild = getattr(channel, "guild", None)
        ctx = scan_ctx(user, channel, source)
        requester = {"user": ctx["user"], "userId": str(user.id), "guild": ctx["guild"], "guildId": str(ctx["guild_id"]),
                     "channel": ctx["channel"], "source": source}
        return await self.bot.sandbox.submit(path, user.id, display, channel_id=channel.id,
                                             status_id=status.id if status is not None else None,
                                             reply_to_id=reply_to.id if reply_to is not None else None,
                                             guild_id=guild.id if guild else None, requester=requester, fresh=fresh)

    async def _channel(self, job: Job):
        if job.channel_id is None:
            return None
        ch = self.bot.get_channel(job.channel_id)
        if ch is None:
            try:
                ch = await self.bot.fetch_channel(job.channel_id)
            except discord.HTTPException:
                return None
        return ch

    async def job_started(self, job: Job) -> None:
        bot = self.bot
        ch = await self._channel(job)
        if ch is None:
            return
        em = discord.Embed(colour=0x2B2D31, title=f"{e('sandbox')}  Sandbox running…",
                           description=f"**{job.display}** is starting in the isolated instance.\n"
                                       f"-# Joins a world, then {bot.cfg.sandbox_seconds}s in-game · no internet · decoy token")
        try:
            if job.status_id:
                await ch.get_partial_message(job.status_id).edit(embed=em)
            elif job.reply_to_id:
                msg = await ch.get_partial_message(job.reply_to_id).reply(embed=em, mention_author=False)
                bot.sandbox.set_status_message(job.id, msg.id)
            else:
                msg = await ch.send(embed=em)
                bot.sandbox.set_status_message(job.id, msg.id)
        except discord.HTTPException:
            pass

    async def job_done(self, job: Job, rep: SandboxReport | None, error: str | None) -> None:
        bot = self.bot
        ch = await self._channel(job)
        em = embeds.scan_error_embed(job.display, f"Sandbox failed: {error}") if rep is None else embeds.sandbox_embed(rep, bot.user)
        guild = bot.get_guild(job.guild_id) if job.guild_id else None
        em = i18n.localize(em, i18n.lang_of(bot, guild))
        content = f"<@{job.user_id}>" if rep is not None and rep.verdict == "malicious" else None
        if ch is not None:
            try:
                if job.status_id:
                    await ch.get_partial_message(job.status_id).edit(embed=em, content=content)
                else:
                    await ch.send(embed=em, content=content)
            except discord.HTTPException:
                try:
                    await ch.send(embed=em, content=content)
                except discord.HTTPException:
                    pass
        guild = bot.get_guild(job.guild_id) if job.guild_id else None
        if rep is not None:
            await bot.log_to(guild, "sandbox_log", embeds.sandbox_embed(rep, bot.user, full=True))

    # ------------------------------------------------------------------------------ auto-scan
    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        if message.author.bot or not message.guild or not message.attachments:
            return
        jars = [a for a in message.attachments if is_jar(a)]
        if not jars:
            return
        in_scan_channel = self.answers_in(message)
        removed = False
        for att in jars[:3]:
            try:
                async with message.channel.typing():
                    result, path = await self.scan_attachment(att, scan_ctx(message.author, message.channel, "upload"))
            except Exception as ex:
                if in_scan_channel:
                    await message.reply(embed=embeds.scan_error_embed(att.filename, str(ex)), mention_author=False)
                continue
            danger = self.dangerous(result)
            if danger and not removed:
                try:
                    await message.delete()
                    removed = True
                except discord.HTTPException:
                    pass
                await self.bot.log_to(message.guild, "modlog", embeds.log_embed(
                    f"{e('danger')} Removed a dangerous jar",
                    f"{message.author.mention} in {message.channel.mention}: **{att.filename}** "
                    f"({result.score} pts{', known rat' if result.blocklisted else ''})\n`{result.sha256}`", RED))
            if not in_scan_channel and not danger:
                continue  # elsewhere only intervene if needed
            auto = self.wants_sandbox(result)
            note = f"{e('queue')} Queued automatically - the report follows below." if auto else ""
            em = i18n.localize(embeds.scan_embed(result, message.author, self.bot.user, note),
                               i18n.lang_of(self.bot, message.guild))
            view = scan_view(result.sha256, self.bot.sandbox.enabled and not auto,
                             community=self.bot.community_link(message.guild))
            if removed:
                out = await message.channel.send(embeds=[embeds.removed_embed(result, message.author), em], view=view)
            else:
                out = await message.reply(embed=em, view=view, mention_author=False)
            if auto:
                await self.enqueue(path, result.name or att.filename, message.author, message.channel, reply_to=out,
                                   source="upload (auto)")

    # -------------------------------------------------------------------------------- cleanup
    @tasks.loop(minutes=20)
    async def cleanup(self) -> None:
        now = time.time()
        for p in self.bot.uploads.glob("*"):
            try:
                if now - p.stat().st_mtime > KEEP_UPLOADS:
                    p.unlink()
            except OSError:
                pass

    async def cog_app_command_error(self, interaction: discord.Interaction, error: app_commands.AppCommandError):
        if isinstance(error, app_commands.CommandOnCooldown):
            msg = f"{e('queue')} Slow down - try again in {error.retry_after:.0f}s."
        else:
            log.exception("command error", exc_info=error)
            msg = f"{e('warn')} Something went wrong: {error}"
        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Scan(bot))
