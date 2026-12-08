"""Info panel (/panel), "Scan with AntiRat" on any message, the scan archive forum, the weekly digest,
the rotating status and the bot profile (/profile)."""
from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

import discord
from discord import app_commands
from discord.ext import commands, tasks

from .. import apiextras, cards, embeds, i18n, panels, results
from ..antirat import ScanResult
from ..theme import BLUE, RED, e, plural

if TYPE_CHECKING:
    from ..bot import AntiRatBot
    from ..sandbox import SandboxReport

log = logging.getLogger("antirat.extras")

ABOUT = ("AntiRat checks Minecraft mods for rats - mods that steal Minecraft, Discord and browser accounts.\n"
         "Drop a .jar or use /scan · suspicious mods run in an isolated sandbox · /report a rat · /hacked if you "
         "were ratted.")
MENU_PER_MINUTE = 4
ARCHIVE_TAG = {"rat": "Known rat", "suspicious": "Suspicious", "malicious": "Sandbox: malicious",
               "sbx-suspicious": "Sandbox: suspicious", "nothing": "Sandbox: nothing", "failed": "Inconclusive"}


class Extras(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        self.presence_i = 0
        self.menu_uses: dict[int, list[float]] = {}  # user id -> recent "Scan with AntiRat" uses
        self.ctx_menu = app_commands.ContextMenu(name="Scan with AntiRat", callback=self.scan_message)
        self.bot.tree.add_command(self.ctx_menu)
        self.presence.start()
        self.digest.start()

    async def cog_unload(self) -> None:
        self.bot.tree.remove_command(self.ctx_menu.name, type=self.ctx_menu.type)
        self.presence.cancel()
        self.digest.cancel()

    # --------------------------------------------------------------------------------- /panel
    @app_commands.command(name="panel", description="Post the AntiRat info panel (buttons: check a mod, report, help)")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.guild_only()
    async def panel_cmd(self, interaction: discord.Interaction) -> None:
        channel = interaction.channel
        if not isinstance(channel, (discord.TextChannel, discord.Thread)):
            await interaction.response.send_message(f"{e('warn')} Use this in a text channel.", ephemeral=True)
            return
        try:
            await channel.send(view=panels.info_panel(self.bot, interaction.guild))
        except discord.Forbidden:
            await interaction.response.send_message(f"{e('warn')} I can't post in this channel.", ephemeral=True)
            return
        await interaction.response.send_message(f"{e('safe')} Panel posted.", ephemeral=True)

    # ------------------------------------------------------------------- "Scan with AntiRat"
    async def scan_message(self, interaction: discord.Interaction, message: discord.Message) -> None:
        """Right-click a message -> Apps -> Scan with AntiRat: checks its jars and jar links, only for you."""
        from .links import URL, looks_like_jar_link
        from .scan import is_jar, scan_ctx
        scan, links = self.bot.get_cog("Scan"), self.bot.get_cog("Links")
        jars = [a for a in message.attachments if is_jar(a)][:3]
        urls = [u.rstrip(".,)>") for u in URL.findall(message.content or "")]
        urls = [u for u in urls if looks_like_jar_link(u)][:2] if links is not None and self.bot.cfg.link_scan else []
        guild = apiextras.guild_of(self.bot, interaction)  # None in DMs and where AntiRat only runs as a user app
        if not jars and not urls:
            await interaction.response.send_message(
                f"{e('info')} " + (i18n.tr("That message has no .jar file or download link to check.",
                                           i18n.lang_of(self.bot, guild)) or ""), ephemeral=True)
            return
        now = time.time()
        recent = [t for t in self.menu_uses.get(interaction.user.id, []) if now - t < 60]
        if len(recent) >= MENU_PER_MINUTE:
            await interaction.response.send_message(
                f"{e('queue')} Slow down - try again in {int(60 - (now - recent[0])) + 1}s.", ephemeral=True)
            return
        self.menu_uses[interaction.user.id] = recent + [now]
        if len(self.menu_uses) > 5000:
            self.menu_uses = {k: v for k, v in self.menu_uses.items() if now - v[-1] < 60}
        await interaction.response.defer(ephemeral=True, thinking=True)
        ctx = scan_ctx(interaction.user, interaction.channel, "context menu")
        for att in jars:
            try:
                result, path = await scan.scan_attachment(att, ctx)  # type: ignore[union-attr]
                view, atts = await scan.result_view(result, interaction.user, path, guild)  # type: ignore[union-attr]
                await self._menu_alarm(guild, interaction, message, att.filename, result)
            except Exception as ex:
                view, atts = scan.error_view(att.filename, str(ex), guild), []  # type: ignore[union-attr]
            await interaction.followup.send(view=view, files=results.as_files(atts), ephemeral=True)
        for url in urls:
            try:
                result, path, _ = await links.scan_url(url, ctx)  # type: ignore[union-attr]
                view, atts = await scan.result_view(result, interaction.user, path, guild,  # type: ignore[union-attr]
                                                    source=f"<{url[:200]}>")
                await self._menu_alarm(guild, interaction, message, url[:80], result)
            except Exception as ex:
                view, atts = scan.error_view(url[:80], str(ex), guild), []  # type: ignore[union-attr]
            await interaction.followup.send(view=view, files=results.as_files(atts), ephemeral=True)

    async def _menu_alarm(self, guild: discord.Guild | None, interaction: discord.Interaction,
                          message: discord.Message, label: str, result) -> None:
        """A dangerous jar found with the menu goes to the server's mod log (only where the bot is a member)."""
        scan = self.bot.get_cog("Scan")
        if guild is None or scan is None or not scan.dangerous(result):  # type: ignore[union-attr]
            return
        await self.bot.log_to(guild, "modlog", embeds.log_embed(
            f"{e('danger')} Dangerous jar found with Scan with AntiRat",
            f"{interaction.user.mention} checked a message of {message.author.mention}: **{label}** "
            f"({result.score} pts) - {message.jump_url}\n`{result.sha256}`", RED))

    # ------------------------------------------------------------------------------- archive
    def _forum(self, guild: discord.Guild) -> discord.ForumChannel | None:
        ch = self.bot.channel(guild, "archive")
        return ch if isinstance(ch, discord.ForumChannel) else None

    async def _post(self, guild: discord.Guild, sha: str, title: str, tag_key: str,
                    view: discord.ui.LayoutView, atts: list[tuple[str, bytes]], rebuild=None) -> None:
        """One forum post per file: the first result opens it, later results (sandbox, rescans) are added."""
        forum = self._forum(guild)
        if forum is None or not sha:
            return
        tag = discord.utils.get(forum.available_tags, name=ARCHIVE_TAG.get(tag_key, ""))
        known = self.bot.store.get("guilds", str(guild.id), "archive", sha[:64])
        thread = None
        if known:
            thread = guild.get_thread(int(known))
            if thread is None:
                try:
                    thread = await guild.fetch_channel(int(known))
                except discord.HTTPException:
                    thread = None
        try:
            if isinstance(thread, discord.Thread):
                if thread.archived:
                    await thread.edit(archived=False)
                sent = await thread.send(view=view, files=results.as_files(atts),
                                         allowed_mentions=discord.AllowedMentions.none())
                if rebuild is not None:
                    await self.bot.media_guard.watch(sent, rebuild)
                if tag and tag not in thread.applied_tags:
                    await thread.edit(applied_tags=(list(thread.applied_tags) + [tag])[-5:])
                return
            created = await forum.create_thread(name=title[:95], view=view, files=results.as_files(atts),
                                                applied_tags=[tag] if tag else [],
                                                allowed_mentions=discord.AllowedMentions.none())
            self.bot.store.set("guilds", str(guild.id), "archive", sha[:64], value=created.thread.id)
            if rebuild is not None:
                await self.bot.media_guard.watch(created.message, rebuild)
        except discord.HTTPException as ex:
            log.warning("archive post in %s: %s", guild.id, ex)

    async def archive_scan(self, guild: discord.Guild, result: ScanResult, path: Path | None,
                           user: discord.abc.User | None) -> None:
        scan = self.bot.get_cog("Scan")
        view, atts = await scan.result_view(result, None, path, guild)  # type: ignore[union-attr]  # no uploader name
        name = result.name or result.file

        async def rebuild():  # same card without the mod icon (if Discord flags it)
            v, a = await scan.result_view(result, None, None, guild)  # type: ignore[union-attr]
            return v, results.as_files(a)
        await self._post(guild, result.sha256, f"{name} · {result.sha256[:8]}", result.verdict, view, atts, rebuild)

    async def archive_sandbox(self, guild: discord.Guild, rep: "SandboxReport", screen: bytes | None = None,
                              icon: bytes | None = None) -> None:
        sha = str(rep.raw.get("sha256") or "")
        if not sha or self._forum(guild) is None:
            return
        lang = i18n.lang_of(self.bot, guild)
        view, atts = await asyncio.to_thread(results.sandbox_layout, self.bot, rep, lang=lang, screen=screen, icon=icon)
        key = "sbx-suspicious" if rep.verdict == "suspicious" else rep.verdict

        async def rebuild():  # same card without the game screen and mod icon (if Discord flags them)
            v, a = await asyncio.to_thread(results.sandbox_layout, self.bot, rep, lang=lang, screen=None, icon=None)
            return v, results.as_files(a)
        await self._post(guild, sha, f"{rep.mod_name} · {sha[:8]}", key, view, atts, rebuild)

    # ------------------------------------------------------------------------------- weekly digest
    def digest_embed(self, guild: discord.Guild, now: float) -> discord.Embed | None:
        week, prev = now - 7 * 86400, now - 14 * 86400
        items = [i for i in self.bot.scanlog._all() if str(i.get("guildId")) == str(guild.id) and i.get("t", 0) >= prev]
        this = [i for i in items if i["t"] >= week]
        last = [i for i in items if i["t"] < week]
        if not this and not last:
            return None
        v_now, v_last = Counter(i.get("verdict") for i in this), Counter(i.get("verdict") for i in last)

        def delta(a: int, b: int) -> str:
            return "" if a == b else f" ({'+' if a > b else ''}{a - b})"
        bad_now = v_now["rat"] + v_now["suspicious"]
        bad_last = v_last["rat"] + v_last["suspicious"]
        em = discord.Embed(colour=BLUE, title=f"{e('chart')}  Weekly AntiRat digest",
                           description=f"{guild.name} · last 7 days")
        em.add_field(name=f"{e('scan')} Mods scanned", value=f"**{len(this)}**{delta(len(this), len(last))}", inline=True)
        em.add_field(name=f"{e('danger')} Rats / suspicious", value=f"**{bad_now}**{delta(bad_now, bad_last)}", inline=True)
        em.add_field(name=f"{e('safe')} Clean", value=f"**{v_now['clean'] + v_now['low'] + v_now['reviewed']}**", inline=True)
        flagged = Counter((i.get("name") or i.get("file") or "?") for i in this if i.get("verdict") in ("rat", "suspicious"))
        if flagged:
            em.add_field(name="Most flagged", value="\n".join(f"`{n[:60]}` ×{c}" for n, c in flagged.most_common(5)),
                         inline=False)
        sources = Counter(i.get("source") or "?" for i in this)
        if sources:
            em.add_field(name="How files came in", value=" · ".join(f"{k} {v}" for k, v in sources.most_common(5)),
                         inline=False)
        em.set_footer(text="Every Monday · scan history of this server")
        em.timestamp = datetime.fromtimestamp(now, timezone.utc)
        return em

    @tasks.loop(hours=1)
    async def digest(self) -> None:
        now = datetime.now(timezone.utc)
        if now.weekday() != 0 or now.hour < 8:  # Monday morning (UTC)
            return
        week = now.strftime("%G-%V")
        for guild in self.bot.guilds:
            if self.bot.store.get("guilds", str(guild.id), "digest_week") == week:
                continue
            self.bot.store.set("guilds", str(guild.id), "digest_week", value=week)
            em = self.digest_embed(guild, time.time())
            if em is not None:
                await self.bot.log_to(guild, "modlog", em)

    @digest.before_loop
    async def _wait_digest(self) -> None:
        await self.bot.wait_until_ready()

    # ------------------------------------------------------------------------------- status
    def presence_texts(self) -> list[str]:
        stats: dict[str, Any] = self.bot.store.get("stats", default={}) or {}
        out = ["for rats · /scan"]
        if stats.get("scans"):
            out.append(f"{stats['scans']:,} mods scanned")
        caught = int(stats.get("rats", 0)) + int(stats.get("suspicious", 0))
        if caught:
            out.append(f"{caught:,} rats caught")
        if stats.get("sandbox"):
            out.append(f"{stats['sandbox']:,} sandbox runs")
        if len(self.bot.guilds) > 1:
            out.append(plural(len(self.bot.guilds), "server"))
        return out

    @tasks.loop(minutes=3)
    async def presence(self) -> None:
        texts = self.presence_texts()
        self.presence_i = (self.presence_i + 1) % len(texts)
        try:
            await self.bot.change_presence(activity=discord.Activity(type=discord.ActivityType.watching,
                                                                     name=texts[self.presence_i]))
        except Exception as ex:
            log.debug("presence: %s", ex)

    @presence.before_loop
    async def _wait_presence(self) -> None:
        await self.bot.wait_until_ready()

    # ------------------------------------------------------------------------------- /profile
    @app_commands.command(name="profile", description="Bot owner: set the bot's banner and About Me text")
    @app_commands.default_permissions(administrator=True)
    async def profile_cmd(self, interaction: discord.Interaction) -> None:
        if not await self.bot.is_owner(interaction.user):
            await interaction.response.send_message(f"{e('lock')} Only the bot owner can change the profile.",
                                                    ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        done, problems = [], []
        png = await asyncio.to_thread(cards.banner)
        if png:
            try:
                await self.bot.user.edit(banner=png)  # type: ignore[union-attr]
                done.append("banner")
            except discord.HTTPException as ex:
                problems.append(f"banner: {ex.text or ex}")
        try:
            app = await self.bot.application_info()
            await app.edit(description=ABOUT)
            done.append("About Me")
        except discord.HTTPException as ex:
            problems.append(f"About Me: {ex.text or ex}")
        text = (f"{e('safe')} Updated: {', '.join(done)}" if done else f"{e('warn')} Nothing changed") + \
               ("\n" + "\n".join(f"-# {p}" for p in problems) if problems else "")
        await interaction.followup.send(text, ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Extras(bot))
