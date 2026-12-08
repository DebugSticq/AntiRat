"""The bot class: shared services (config, storage, scanner, sandbox) and startup."""
from __future__ import annotations

import asyncio

import logging
import time
from pathlib import Path

import aiohttp
import discord
from discord.ext import commands

from . import __version__, apiextras, theme
from .antirat import AntiRatScanner
from .config import Config
from .mediaguard import MediaGuard
from .results import DetailsButton, DetailsStore
from .sandbox import SandboxManager
from .scanlog import ScanLog
from .storage import Storage
from .views import (ChecklistButton, CloseTicketButton, HelpTicketView, ReportButton, ReviewButton,
                    ReviewRequestButton, RolesView, SandboxButton, VerifyView)
from .virustotal import VirusTotal
from .panels import PANEL_ITEMS

log = logging.getLogger("antirat.bot")

EMOJI_DIR = Path(__file__).resolve().parent.parent / "assets" / "emojis"
COGS = ("setup", "scan", "links", "lookup", "report", "verify", "info", "guard", "community", "updates", "status",
        "admin", "extras")


class AntiRatBot(commands.Bot):
    def __init__(self, cfg: Config):
        intents = discord.Intents.default()
        intents.members = True          # welcome / verification (privileged, enable in the developer portal)
        intents.message_content = True  # auto-scan of uploaded jars + token guard (privileged)
        super().__init__(command_prefix=commands.when_mentioned, intents=intents, help_command=None,
                         allowed_mentions=discord.AllowedMentions(everyone=False, users=True, roles=False),
                         activity=discord.Activity(type=discord.ActivityType.watching, name="for rats · /scan"))
        self.cfg = cfg
        self.store = Storage(cfg.data_dir / "state.json")
        self.scanner = AntiRatScanner(cfg.data_dir, cfg.github_repo)
        self.sandbox = SandboxManager(self)
        self.scanlog = ScanLog(cfg.data_dir / "scan-history.jsonl")
        self.dashboard = None  # antiratbot.dashboard.server.Dashboard when DASHBOARD_ENABLED
        self.virustotal = VirusTotal(cfg.virustotal_key)
        self.uploads = cfg.data_dir / "uploads"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.details = DetailsStore(cfg.data_dir / "details")
        self.media_guard = MediaGuard(self)
        self.http_session: aiohttp.ClientSession | None = None
        self.started = time.time()

    # ------------------------------------------------------------------------------------ startup
    async def setup_hook(self) -> None:
        self.http_session = aiohttp.ClientSession(
            headers={"User-Agent": f"AntiRat-Discord-Bot/{__version__} (+https://github.com/{self.cfg.github_repo})"},
            timeout=aiohttp.ClientTimeout(total=60))
        await self._sync_emojis()
        for name in COGS:
            await self.load_extension(f"antiratbot.cogs.{name}")
        self.add_view(VerifyView())
        self.add_view(RolesView())
        self.add_view(HelpTicketView())
        self.add_dynamic_items(SandboxButton, ReportButton, ReviewButton, ReviewRequestButton, ChecklistButton,
                               CloseTicketButton, DetailsButton, *PANEL_ITEMS)
        try:
            await self.scanner.ensure_java(self.http_session)
        except Exception as e:
            log.error("No Java runtime: %s", e)
        try:
            await self.scanner.update(self.http_session)
            await self.scanner.refresh_rules(self.http_session)
        except Exception as e:  # keep running - updates are retried by the updates cog
            log.warning("Scanner update at startup failed: %s", e)
        asyncio.create_task(self.scanner.warm())  # first scan after a restart is fast too
        if not self.scanner.available():
            log.error("Scanner not ready: needs Java 21+ (downloaded automatically) and access to GitHub.")
        await self.sandbox.start()
        if self.cfg.dashboard_enabled:
            from .dashboard.server import Dashboard
            self.dashboard = Dashboard(self)
            try:
                await self.dashboard.start()
            except Exception as ex:  # a taken port must not stop the bot
                log.error("Dashboard could not start: %s", ex)
        apiextras.apply(self.tree)
        if self.cfg.public_mode:
            # Global commands for every server; remove old guild copies so the home server shows no duplicates.
            if self.cfg.guild_id:
                home = discord.Object(id=self.cfg.guild_id)
                self.tree.clear_commands(guild=home)
                await self.tree.sync(guild=home)
            synced = await self._sync_global()
            log.info("Public mode: synced %d global commands (can take up to an hour to show up)", len(synced))
        elif self.cfg.guild_id:
            guild = discord.Object(id=self.cfg.guild_id)
            self.tree.copy_global_to(guild=guild)
            synced = await self.tree.sync(guild=guild)
            log.info("Synced %d commands to guild %s", len(synced), self.cfg.guild_id)
        else:
            synced = await self._sync_global()
            log.info("Synced %d global commands (can take up to an hour to show up)", len(synced))

    async def _sync_global(self) -> list:
        """Global sync; with USER_INSTALL the scan commands also work as a user-installed app (DMs, group DMs,
        servers without the bot). If Discord refuses that, sync without it."""
        n = apiextras.set_user_install(self.tree.get_commands(), self.cfg.user_install)
        try:
            return await self.tree.sync()
        except discord.HTTPException as ex:
            if not n:
                raise
            log.warning("User install refused by Discord (%s) - switch on 'User Install' in the Developer Portal "
                        "(Installation). Syncing without it.", ex)
            apiextras.set_user_install(self.tree.get_commands(), False)
            return await self.tree.sync()

    async def _sync_emojis(self) -> None:
        """Uploads the custom emojis as application emojis (owned by the bot, usable in every server)."""
        try:
            existing = {em.name: em for em in await self.fetch_application_emojis()}
        except discord.HTTPException as e:
            log.warning("Cannot list application emojis: %s - using fallback emojis", e)
            return
        for png in sorted(EMOJI_DIR.glob("ar_*.png")):
            if png.stem not in existing:
                try:
                    existing[png.stem] = await self.create_application_emoji(name=png.stem, image=png.read_bytes())
                    log.info("Uploaded emoji %s", png.stem)
                except discord.HTTPException as e:
                    log.warning("Could not upload emoji %s: %s", png.stem, e)
        theme.set_emojis(list(existing.values()))

    async def on_raw_message_edit(self, payload: discord.RawMessageUpdateEvent) -> None:
        await self.media_guard.on_raw_edit(payload)

    async def on_ready(self) -> None:
        log.info("Logged in as %s (%s) in %d server(s)", self.user, self.user.id if self.user else "?", len(self.guilds))

    async def close(self) -> None:
        await self.scanner.close()
        await self.sandbox.stop()
        if self.dashboard:
            await self.dashboard.stop()
        if self.http_session:
            await self.http_session.close()
        await super().close()

    # ------------------------------------------------------------------------------------ helpers
    def channel(self, guild: discord.Guild, key: str) -> discord.abc.GuildChannel | None:
        cid = self.store.channel_id(guild.id, key)
        return guild.get_channel(cid) if cid else None

    def home_guild(self) -> discord.Guild | None:
        """The AntiRat community server (GUILD_ID)."""
        return self.get_guild(self.cfg.guild_id) if self.cfg.guild_id else None

    def is_home(self, guild: discord.Guild | None) -> bool:
        if not self.cfg.guild_id:
            return guild is not None and not self.cfg.public_mode
        return guild is not None and guild.id == self.cfg.guild_id

    def channel_or_home(self, guild: discord.Guild | None, key: str) -> discord.abc.GuildChannel | None:
        """The channel in this server, or (public mode) the one in the AntiRat server."""
        ch = self.channel(guild, key) if guild else None
        if ch is None and self.cfg.public_mode:
            home = self.home_guild()
            if home is not None:
                ch = self.channel(home, key)
        return ch

    def community_link(self, guild: discord.Guild | None) -> str:
        """Invite to the AntiRat server, shown under results in other servers."""
        return "" if self.is_home(guild) else self.cfg.community_invite

    def role(self, guild: discord.Guild, key: str) -> discord.Role | None:
        rid = self.store.role_id(guild.id, key)
        return guild.get_role(rid) if rid else None

    def is_staff(self, member: discord.abc.User) -> bool:
        if not isinstance(member, discord.Member):
            return False
        if member.guild_permissions.manage_messages or member.guild_permissions.administrator:
            return True
        keys = {self.store.role_id(member.guild.id, k) for k in ("moderator", "maintainer")}
        return any(r.id in keys for r in member.roles)

    async def log_to(self, guild: discord.Guild | None, key: str, embed: discord.Embed,
                     view: discord.ui.View | None = None) -> None:
        if guild is None:
            return
        ch = self.channel(guild, key)
        if isinstance(ch, discord.TextChannel):
            try:
                await ch.send(embed=embed, view=view or discord.utils.MISSING)
            except discord.HTTPException as e:
                log.warning("Could not log to %s: %s", key, e)

    # ------------------------------------------------------------- entry points used by views.py
    async def community_verify(self, interaction: discord.Interaction) -> None:
        await self.get_cog("Community").verify(interaction)  # type: ignore[union-attr]

    async def community_toggle_role(self, interaction: discord.Interaction, key: str) -> None:
        await self.get_cog("Community").toggle_role(interaction, key)  # type: ignore[union-attr]

    async def sandbox_from_button(self, interaction: discord.Interaction, sha: str) -> None:
        await self.get_cog("Scan").sandbox_button(interaction, sha)  # type: ignore[union-attr]

    async def report_submit(self, interaction: discord.Interaction, data: dict, attachment) -> None:
        await self.get_cog("Report").submit(interaction, data, attachment)  # type: ignore[union-attr]

    async def report_review(self, interaction: discord.Interaction, action: str, reporter: int) -> None:
        await self.get_cog("Report").review(interaction, action, reporter)  # type: ignore[union-attr]
