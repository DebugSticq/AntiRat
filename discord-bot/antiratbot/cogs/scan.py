"""/scan, /sandbox and the automatic scan of every uploaded jar."""
from __future__ import annotations

import asyncio
import io
import logging
import os
import re
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands, tasks

from .. import apiextras, cards, embeds, i18n, results, sounds
from ..antirat import ScanResult, sha256_file
from ..sandbox import Job, SandboxReport
from ..theme import RED, e

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.scan")

JAR_SUFFIXES = (".jar", ".jar.disabled")
KEEP_UPLOADS = 2 * 3600
# sandbox queue order: the higher, the earlier. Automatic runs use the static score (dangerous mods first),
# someone who asked for a run explicitly is in between, review requests come last.
PRIO_REQUEST = 15
PRIO_REVIEW = 5
NOT_HERE = (f"{e('info')} The sandbox report is posted by the bot itself, so it only runs where the bot is: on a "
            "server with AntiRat, or in a DM with the bot.")


def alarm_message(bot: "AntiRatBot", text: str) -> tuple[str, list[discord.File]]:
    """The ping for a malicious result with an audible warning (ALARM_SOUND): an audio link Discord plays inline
    (ALARM_SOUND_URL) or the built-in sound as a small attachment."""
    cfg = bot.cfg
    if not cfg.alarm_sound:
        return text, []
    if cfg.alarm_sound_url:
        return f"{text}\n{cfg.alarm_sound_url}", []
    return text, [discord.File(io.BytesIO(sounds.alarm_wav()), filename="antirat-alarm.wav",
                               description="AntiRat warning sound")]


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
        self.live_loop.start()
        bot.sandbox.handler = self
        self.live_state: dict[str, tuple[int, int]] = {}   # job id -> (stage, percent) last shown
        self.screens: dict[str, bytes] = {}                # job id -> last picture of the game screen
        self.icons: dict[str, bytes | None] = {}           # job id -> mod icon (for the result card)
        self.still: set[str] = set()                       # job ids whose status message has no animation

    def cog_unload(self) -> None:
        self.cleanup.cancel()
        self.live_loop.cancel()

    async def send_result(self, send, result: ScanResult, user: discord.abc.User | None, path: Path | None,
                          guild: discord.Guild | None, **kw):
        """Sends a result card (send = followup.send / reply / channel.send) and watches it: if Discord flags the
        mod icon as explicit or violent, the card is replaced by one without it."""
        view, atts = await self.result_view(result, user, path, guild, **kw)
        msg = await send(view=view, files=results.as_files(atts))

        async def rebuild():
            v, a = await self.result_view(result, user, None, guild, **kw)
            return v, results.as_files(a)
        if msg is not None and not getattr(getattr(msg, "flags", None), "ephemeral", False):
            await self.bot.media_guard.watch(msg, rebuild)
        return msg

    # ------------------------------------------------------------------------------- result cards
    async def result_view(self, result: ScanResult, user: discord.abc.User | None, path: Path | None,
                          guild: discord.Guild | None, *, note: str = "", notice: str = "", source: str = "",
                          sandbox_button: bool = True):
        icon = await asyncio.to_thread(cards.mod_icon, path) if path is not None else None
        return await asyncio.to_thread(
            results.scan_layout, self.bot, result, user, note=note, icon=icon, lang=i18n.lang_of(self.bot, guild),
            sandbox=self.bot.sandbox.enabled and sandbox_button, community=self.bot.community_link(guild),
            notice=notice, source=source)

    async def archive(self, guild: discord.Guild | None, result: ScanResult, path: Path | None,
                      user: discord.abc.User | None) -> None:
        """Suspicious results and known rats also go to the scan-archive forum (if the server has one)."""
        extras = self.bot.get_cog("Extras")
        if extras is None or guild is None or result.verdict not in ("rat", "suspicious"):
            return
        try:
            await extras.archive_scan(guild, result, path, user)  # type: ignore[union-attr]
        except Exception:
            log.exception("scan archive")

    def error_view(self, name: str, reason: str, guild: discord.Guild | None, title: str = "Scan failed"):
        return results.error_card(name, reason, i18n.lang_of(self.bot, guild), title)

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
        # the VirusTotal lookup only needs the hash, so it runs while the jar is being scanned
        vt_task = None
        if self.bot.virustotal.enabled and self.bot.http_session:
            sha = path.stem if re.fullmatch(r"[0-9a-f]{64}", path.stem) else await asyncio.to_thread(sha256_file, path)
            vt_task = asyncio.create_task(self.bot.virustotal.lookup(self.bot.http_session, sha))
        try:
            result = await self.bot.scanner.scan(path)
        except BaseException:
            if vt_task is not None:
                vt_task.cancel()
            raise
        result.file = filename
        if vt_task is not None:
            try:
                result.extra["vt"] = await vt_task
            except Exception as ex:
                log.debug("VirusTotal: %s", ex)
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
        guild = apiextras.guild_of(self.bot, interaction)       # None where the bot only runs as a user app
        present = apiextras.bot_present(self.bot, interaction)  # can it post the sandbox report here later?
        try:
            result, path = await self.scan_attachment(file, scan_ctx(interaction.user, interaction.channel, "/scan"))
        except Exception as ex:
            await interaction.followup.send(view=self.error_view(file.filename, str(ex), guild), ephemeral=private)
            return
        auto = self.wants_sandbox(result) and not private and present  # private results can't receive a late report
        note = "Queued automatically - the report follows below." if auto else ""

        async def send(**kw):
            return await interaction.followup.send(ephemeral=private, wait=True, **kw)
        msg = await self.send_result(send, result, interaction.user, path, guild, note=note,
                                     sandbox_button=not auto and present)
        if not private:
            await self.archive(guild, result, path, interaction.user)
        if auto:
            await self.enqueue(path, result.name or file.filename, interaction.user, msg.channel, reply_to=msg,
                               source="/scan (auto)", priority=result.score)
        if self.dangerous(result) and guild:
            await self.bot.log_to(guild, "modlog", embeds.log_embed(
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
        if not apiextras.bot_present(self.bot, interaction):
            await interaction.response.send_message(NOT_HERE, ephemeral=True)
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
            await interaction.followup.send(view=self.error_view(file.filename, str(ex), interaction.guild))
            return
        msg = await interaction.followup.send(view=self.queued_view(file.filename, interaction.guild), wait=True)
        await self.enqueue(path, file.filename, interaction.user, msg.channel, status=msg, source="/sandbox")

    async def sandbox_button(self, interaction: discord.Interaction, sha: str) -> None:
        if not self.bot.sandbox.enabled:
            await interaction.response.send_message(f"{e('warn')} The sandbox is not enabled.", ephemeral=True)
            return
        if not apiextras.bot_present(self.bot, interaction):
            await interaction.response.send_message(NOT_HERE, ephemeral=True)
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
        await interaction.response.send_message(view=self.queued_view(name, interaction.guild))
        status = await interaction.original_response()
        await self.enqueue(path, name, interaction.user, status.channel, status=status, source="button")

    # ---------------------------------------------------------------------------------- sandbox
    def queued_view(self, name: str, guild: discord.Guild | None, priority: int = PRIO_REQUEST) -> discord.ui.LayoutView:
        sb = self.bot.sandbox
        return results.sandbox_status_layout(name, 0, 0.0, position=sb.position() + 1, eta=sb.eta(priority=priority),
                                             seconds=self.bot.cfg.sandbox_seconds, lang=i18n.lang_of(self.bot, guild))

    async def enqueue(self, path: Path, display: str, user: discord.abc.User, channel, *, status=None,
                      reply_to: discord.Message | None = None, source: str = "", fresh: bool = False,
                      priority: int = PRIO_REQUEST) -> Job:
        """Queues a sandbox run. The job only keeps ids, so it survives a restart and its message can still be
        updated hours later (interaction tokens expire after 15 minutes, channel messages do not)."""
        guild = getattr(channel, "guild", None)
        ctx = scan_ctx(user, channel, source)
        requester = {"user": ctx["user"], "userId": str(user.id), "guild": ctx["guild"], "guildId": str(ctx["guild_id"]),
                     "channel": ctx["channel"], "source": source}
        icon = await asyncio.to_thread(cards.mod_icon, path)
        job = await self.bot.sandbox.submit(path, user.id, display, channel_id=channel.id,
                                             status_id=status.id if status is not None else None,
                                             reply_to_id=reply_to.id if reply_to is not None else None,
                                             guild_id=guild.id if guild else None, requester=requester, fresh=fresh,
                                             priority=priority)
        self.icons[job.id] = icon
        return job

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
        guild = bot.get_guild(job.guild_id) if job.guild_id else None
        anim = results.running_files()  # animated picture, uploaded once - the live edits keep it
        view = results.sandbox_status_layout(job.display, 1, 0.05, seconds=bot.cfg.sandbox_seconds,
                                             lang=i18n.lang_of(bot, guild), eta=int(bot.sandbox.avg_run()),
                                             animated=bool(anim))
        self.live_state[job.id] = (1, 5)
        try:
            if job.status_id:
                await ch.get_partial_message(job.status_id).edit(view=view, embed=None, content=None,
                                                                 attachments=results.as_files(anim))
            elif job.reply_to_id:
                msg = await ch.get_partial_message(job.reply_to_id).reply(view=view, files=results.as_files(anim),
                                                                         mention_author=False)
                bot.sandbox.set_status_message(job.id, msg.id)
            else:
                msg = await ch.send(view=view, files=results.as_files(anim))
                bot.sandbox.set_status_message(job.id, msg.id)
        except discord.HTTPException as ex:
            log.debug("sandbox status message: %s", ex)

    async def job_done(self, job: Job, rep: SandboxReport | None, error: str | None) -> None:
        bot = self.bot
        ch = await self._channel(job)
        guild = bot.get_guild(job.guild_id) if job.guild_id else None
        lang = i18n.lang_of(bot, guild)
        screen = self.screens.pop(job.id, None)
        icon = self.icons.pop(job.id, None)
        self.live_state.pop(job.id, None)
        self.still.discard(job.id)
        if rep is None:
            view, atts = results.error_card(job.display, str(error), lang, "Sandbox failed"), []
        else:
            view, atts = await asyncio.to_thread(results.sandbox_layout, bot, rep, lang=lang, screen=screen,
                                                 icon=icon, key=job.id)
        if ch is not None:
            sent = None
            if rep is not None and (screen or icon):
                async def rebuild():
                    v, a = await asyncio.to_thread(results.sandbox_layout, bot, rep, lang=lang, screen=None, icon=None,
                                                   key=job.id)
                    return v, results.as_files(a)
            else:
                rebuild = None
            try:
                if job.status_id:
                    sent = await ch.get_partial_message(job.status_id).edit(
                        view=view, embed=None, content=None, attachments=results.as_files(atts))
                else:
                    sent = await ch.send(view=view, files=results.as_files(atts))
            except discord.HTTPException:
                try:
                    sent = await ch.send(view=view, files=results.as_files(atts))
                except discord.HTTPException as ex:
                    log.warning("sandbox result not posted: %s", ex)
            if sent is not None and rebuild is not None:
                await bot.media_guard.watch(sent, rebuild)
            # V2 messages have no text content, so a malicious result pings in a short reply
            if sent is not None and rep is not None and rep.verdict == "malicious":
                text, files = alarm_message(bot, f"<@{job.user_id}> {e('danger')} "
                                            + (i18n.tr("Malicious behaviour observed", lang) or ""))
                try:
                    await sent.reply(text, files=files, mention_author=False)
                except (discord.HTTPException, AttributeError):
                    pass
        if rep is not None:
            await bot.log_to(guild, "sandbox_log", embeds.sandbox_embed(rep, bot.user, full=True))
            extras = bot.get_cog("Extras")
            if extras is not None and guild is not None:
                await extras.archive_sandbox(guild, rep, screen, icon)  # type: ignore[union-attr]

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
                    await message.reply(view=self.error_view(att.filename, str(ex), message.guild), mention_author=False)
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
            note = "Queued automatically - the report follows below." if auto else ""
            notice = embeds.removed_notice(result, message.author) if removed else ""
            if removed:
                async def send(**kw):
                    return await message.channel.send(allowed_mentions=discord.AllowedMentions.none(), **kw)
            else:
                async def send(**kw):
                    return await message.reply(mention_author=False, **kw)
            out = await self.send_result(send, result, message.author, path, message.guild, note=note, notice=notice,
                                         sandbox_button=not auto)
            await self.archive(message.guild, result, path, message.author)
            if auto:
                await self.enqueue(path, result.name or att.filename, message.author, message.channel, reply_to=out,
                                   source="upload (auto)", priority=result.score)

    # ------------------------------------------------------------------------------ live progress
    @tasks.loop(seconds=12)
    async def live_loop(self) -> None:
        """Moves the progress bar of every running sandbox job and keeps the last picture of its game screen."""
        jobs = [j for j in self.bot.sandbox.running.values() if j.status_id and j.channel_id]
        if not jobs:
            return
        try:
            live = await self.bot.sandbox.live()
        except Exception as ex:
            log.debug("live view: %s", ex)
            return
        by_job = {str((r.get("requester") or {}).get("jobId", "")): r for r in live.get("runs", [])}
        for job in jobs:
            run = by_job.get(job.id)
            if run is None:
                continue
            stage, progress, detail = results.stage_of(run)
            stage = max(stage, 1)  # the bot already marked it as started
            pct = int(progress * 100) // 5 * 5
            if stage == 2 and self.live_loop.current_loop % 2 == 0:
                try:
                    shot = await self.bot.sandbox.screen(run["id"])
                    if shot and len(shot) < 6 * 1024 * 1024:
                        self.screens[job.id] = shot
                except Exception:
                    pass
            if self.live_state.get(job.id) == (stage, pct):
                continue
            self.live_state[job.id] = (stage, pct)
            ch = await self._channel(job)
            if ch is None:
                continue
            guild = self.bot.get_guild(job.guild_id) if job.guild_id else None
            left = int(self.bot.sandbox.avg_run() - (time.time() - (job.started_at or time.time())))
            kw = dict(seconds=run.get("seconds") or self.bot.cfg.sandbox_seconds, lang=i18n.lang_of(self.bot, guild),
                      eta=max(30, left))
            animated = job.id not in self.still and bool(results.running_files())
            view = results.sandbox_status_layout(job.display, stage, progress, detail, animated=animated, **kw)
            try:
                await ch.get_partial_message(job.status_id).edit(view=view)
            except discord.HTTPException as ex:
                log.debug("live edit: %s", ex)
                if animated:  # status message without the picture (posted before an update): plain layout
                    self.still.add(job.id)
                    try:
                        await ch.get_partial_message(job.status_id).edit(
                            view=results.sandbox_status_layout(job.display, stage, progress, detail, **kw))
                    except discord.HTTPException:
                        pass

    @live_loop.before_loop
    async def _wait_live(self) -> None:
        await self.bot.wait_until_ready()

    # -------------------------------------------------------------------------------- cleanup
    @tasks.loop(minutes=20)
    async def cleanup(self) -> None:
        await self.bot.scanner.stop_idle()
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
