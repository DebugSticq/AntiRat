"""Scans jars behind download links (instead of people downloading them) - /scan-url and links in messages.

Only https links to well-known download hosts are fetched, every redirect is checked against the same list, and the
download is size-limited and must be a zip/jar. That keeps the bot from being pointed at internal addresses.
"""
from __future__ import annotations

import logging
import os
import re
import uuid
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import unquote, urljoin, urlparse

import aiohttp
import discord
from discord import app_commands
from discord.ext import commands

from .. import embeds, i18n
from ..antirat import sha256_file
from ..theme import RED, e
from ..views import scan_view

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.links")

URL = re.compile(r"https://[^\s<>()\"']+", re.I)
ALLOWED_HOSTS = (
    "cdn.discordapp.com", "media.discordapp.net",
    "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
    "raw.githubusercontent.com", "codeload.github.com",
    "cdn.modrinth.com", "edge.forgecdn.net", "mediafilez.forgecdn.net",
    "gitlab.com", "codeberg.org",
    "www.dropbox.com", "dl.dropboxusercontent.com", "dl.dropbox.com",
)


def allowed(url: str) -> bool:
    try:
        u = urlparse(url)
    except ValueError:
        return False
    return u.scheme == "https" and (u.hostname or "").lower() in ALLOWED_HOSTS and not u.username and u.port in (None, 443)


def looks_like_jar_link(url: str) -> bool:
    u = urlparse(url)
    path = unquote(u.path).lower()
    return allowed(url) and (path.endswith(".jar") or path.endswith(".jar.disabled")
                             or ("/releases/download/" in path and path.endswith(".jar")))


def normalise(url: str) -> str:
    u = urlparse(url)
    if (u.hostname or "").endswith("dropbox.com") and "dl=0" in u.query:
        return url.replace("dl=0", "dl=1")
    return url


class Links(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    async def download(self, url: str) -> tuple[Path, str]:
        """Downloads a jar from an allowed host; returns (stored path, file name)."""
        session = self.bot.http_session
        assert session is not None
        url = normalise(url)
        if not allowed(url):
            raise ValueError("Only https links to known download sites are scanned "
                             "(Discord, GitHub, Modrinth, CurseForge, GitLab, Codeberg, Dropbox).")
        limit = self.bot.cfg.max_jar_bytes
        for _ in range(6):  # follow redirects by hand, checking every hop
            async with session.get(url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=90)) as r:
                if r.status in (301, 302, 303, 307, 308):
                    nxt = urljoin(url, r.headers.get("Location", ""))
                    if not allowed(nxt):
                        raise ValueError("The link redirects to a site that is not on the allow list.")
                    url = nxt
                    continue
                if r.status != 200:
                    raise ValueError(f"Download failed (HTTP {r.status}).")
                if int(r.headers.get("Content-Length") or 0) > limit:
                    raise ValueError(f"File too large (limit {self.bot.cfg.max_jar_mb} MB).")
                name = os.path.basename(unquote(urlparse(url).path)) or "download.jar"
                cd = r.headers.get("Content-Disposition", "")
                m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', cd)
                if m:
                    name = os.path.basename(unquote(m.group(1)))
                tmp = self.bot.uploads / f"{uuid.uuid4().hex}.part"
                size = 0
                with tmp.open("wb") as f:
                    async for chunk in r.content.iter_chunked(65536):
                        size += len(chunk)
                        if size > limit:
                            f.close()
                            tmp.unlink(missing_ok=True)
                            raise ValueError(f"File too large (limit {self.bot.cfg.max_jar_mb} MB).")
                        f.write(chunk)
                break
        else:
            raise ValueError("Too many redirects.")
        with tmp.open("rb") as f:
            if f.read(2) != b"PK":
                tmp.unlink(missing_ok=True)
                raise ValueError("That link does not point to a jar file.")
        sha = sha256_file(tmp)
        final = self.bot.uploads / f"{sha}.jar"
        os.replace(tmp, final)
        if not name.lower().endswith((".jar", ".jar.disabled")):
            name += ".jar"
        self.bot.get_cog("Scan").store_name(sha, name)  # type: ignore[union-attr]
        return final, name

    async def scan_url(self, url: str, ctx: dict | None = None):
        path, name = await self.download(url)
        scan = self.bot.get_cog("Scan")
        return await scan.scan_file(path, name, ctx), path, name  # type: ignore[union-attr]

    @app_commands.command(name="scan-url", description="Check a mod jar behind a download link (without downloading it yourself)")
    @app_commands.describe(url="Direct download link (Discord, GitHub release, Modrinth, CurseForge, Dropbox …)",
                           private="Only you can see the result")
    @app_commands.checks.cooldown(3, 60.0, key=lambda i: i.user.id)
    async def scan_url_cmd(self, interaction: discord.Interaction, url: str, private: bool = False) -> None:
        await interaction.response.defer(ephemeral=private, thinking=True)
        try:
            from .scan import scan_ctx
            result, path, name = await self.scan_url(url.strip(), scan_ctx(interaction.user, interaction.channel, "/scan-url"))
        except Exception as ex:
            await interaction.followup.send(embed=embeds.scan_error_embed(url[:80], str(ex)), ephemeral=private)
            return
        scan = self.bot.get_cog("Scan")
        auto = scan.wants_sandbox(result) and not private  # type: ignore[union-attr]
        note = f"{e('queue')} Queued automatically - the report follows below." if auto else ""
        em = i18n.localize(embeds.scan_embed(result, interaction.user, self.bot.user, note), i18n.lang_of(self.bot, interaction.guild))
        em.add_field(name=f"{e('link')} Source", value=f"<{url[:200]}>", inline=False)
        msg = await interaction.followup.send(embed=em, view=scan_view(
            result.sha256, self.bot.sandbox.enabled and not auto, community=self.bot.community_link(interaction.guild)),
            ephemeral=private, wait=True)
        if auto:
            await scan.enqueue(path, name, interaction.user, msg.channel, reply_to=msg,  # type: ignore[union-attr]
                               source="/scan-url (auto)")

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        if not self.bot.cfg.link_scan or message.author.bot or not message.guild or not message.content:
            return
        links = [u.rstrip(".,)>") for u in URL.findall(message.content)]
        links = [u for u in links if looks_like_jar_link(u)][:2]
        if not links:
            return
        in_scan_channel = self.bot.get_cog("Scan").answers_in(message)  # type: ignore[union-attr]
        scan = self.bot.get_cog("Scan")
        removed = False
        for url in links:
            try:
                async with message.channel.typing():
                    from .scan import scan_ctx
                    result, path, name = await self.scan_url(url, scan_ctx(message.author, message.channel, "link"))
            except Exception as ex:
                if in_scan_channel:
                    await message.reply(embed=embeds.scan_error_embed(url[:80], str(ex)), mention_author=False)
                continue
            danger = scan.dangerous(result)  # type: ignore[union-attr]
            if danger and not removed:
                try:
                    await message.delete()  # the link leads to malware - don't leave it up
                    removed = True
                except discord.HTTPException:
                    pass
                await self.bot.log_to(message.guild, "modlog", embeds.log_embed(
                    f"{e('danger')} Removed a link to a dangerous jar",
                    f"{message.author.mention} in {message.channel.mention}: **{name}** ({result.score} pts)\n"
                    f"<{url[:300]}>\n`{result.sha256}`", RED))
            em = i18n.localize(embeds.scan_embed(result, message.author, self.bot.user), i18n.lang_of(self.bot, message.guild))
            em.add_field(name=f"{e('link')} Source", value="link removed" if removed else f"<{url[:200]}>", inline=False)
            view = scan_view(result.sha256, self.bot.sandbox.enabled, community=self.bot.community_link(message.guild))
            if removed:
                await message.channel.send(embeds=[embeds.removed_embed(result, message.author), em], view=view)
            elif in_scan_channel or result.verdict in ("suspicious", "rat"):
                await message.reply(embed=em, view=view, mention_author=False)

    async def cog_app_command_error(self, interaction: discord.Interaction, error: app_commands.AppCommandError):
        msg = (f"{e('queue')} Slow down - try again in {error.retry_after:.0f}s."
               if isinstance(error, app_commands.CommandOnCooldown) else f"{e('warn')} {error}")
        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Links(bot))
