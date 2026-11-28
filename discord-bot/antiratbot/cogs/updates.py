"""Background job: keeps the scanner + signed rules current and announces new releases / blocklist updates."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import discord
from discord.ext import commands, tasks

from .. import embeds
from ..theme import e

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.updates")


class Updates(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        self.loop.start()

    def cog_unload(self) -> None:
        self.loop.cancel()

    @tasks.loop(minutes=15)
    async def loop(self) -> None:
        session = self.bot.http_session
        if session is None:
            return
        try:
            await self.bot.scanner.update(session)
        except Exception as ex:
            log.warning("scanner update failed: %s", ex)
        await self._release(session)
        await self._rules(session)

    @loop.before_loop
    async def _wait(self) -> None:
        await self.bot.wait_until_ready()

    async def _release(self, session) -> None:
        repo = self.bot.cfg.github_repo
        try:
            async with session.get(f"https://api.github.com/repos/{repo}/releases/latest",
                                   headers={"Accept": "application/vnd.github+json"}) as r:
                if r.status != 200:
                    return
                rel = await r.json()
        except Exception as ex:
            log.warning("release check failed: %s", ex)
            return
        tag = rel.get("tag_name")
        last = self.bot.store.get("last_release")
        if not tag or tag == last:
            return
        self.bot.store.set("last_release", value=tag)
        if last is None:
            return  # first start: remember, don't announce an old release
        await self._announce("announcements", "release_pings", embeds.release_embed(rel, self.bot.user))

    async def _rules(self, session) -> None:
        try:
            before = len(await self.bot.scanner.blocklist())
            trusted_before = set(await self.bot.scanner.trusted())
            changed = await self.bot.scanner.refresh_rules(session)
        except Exception as ex:
            log.warning("rules refresh failed: %s", ex)
            return
        if not changed:
            return
        after_list = await self.bot.scanner.blocklist()
        trusted_after = await self.bot.scanner.trusted()
        new_reviewed = [h for h in trusted_after if h not in trusted_before]
        repo = self.bot.cfg.github_repo
        message, url = "New signed rules were published.", f"https://github.com/{repo}/tree/main/rules"
        try:
            async with session.get(f"https://api.github.com/repos/{repo}/commits",
                                   params={"path": "rules/rules.bin", "per_page": "1"}) as r:
                if r.status == 200:
                    commits = await r.json()
                    if commits:
                        message = commits[0]["commit"]["message"].splitlines()[0]
                        url = commits[0]["html_url"]
        except Exception:
            pass
        first = self.bot.store.get("rules_seen") is None
        self.bot.store.set("rules_seen", value=self.bot.scanner.blocklist_rules)
        if first:
            return
        added = max(0, len(after_list) - before)
        if added or not new_reviewed:
            await self._announce("rule_updates", "rule_pings", embeds.rules_update_embed(
                message, url, self.bot.scanner.blocklist_rules, added, self.bot.user, len(new_reviewed)))
        # Newly reviewed files (manual approvals and trusted-developer auto-reviews) - only when they are live
        for h in new_reviewed[:10]:
            await self._announce("verified", "", embeds.reviewed_announce_embed(trusted_after[h], h, self.bot.user))
        if len(new_reviewed) > 10:
            await self._announce("verified", "", embeds.log_embed(
                f"{e('reviewed')} …and {len(new_reviewed) - 10} more reviewed files", "Use `/hash` to look one up."))

    async def _announce(self, channel_key: str, role_key: str, embed: discord.Embed) -> None:
        for guild in self.bot.guilds:
            ch = self.bot.channel(guild, channel_key)
            if not isinstance(ch, discord.TextChannel):
                continue
            role = self.bot.role(guild, role_key) if role_key else None
            try:
                msg = await ch.send(content=f"{e('bell')} {role.mention}" if role else None, embed=embed,
                                    allowed_mentions=discord.AllowedMentions(roles=[role] if role else []))
                if ch.is_news():
                    await msg.publish()
            except discord.HTTPException as ex:
                log.warning("announce in %s failed: %s", guild.name, ex)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Updates(bot))
