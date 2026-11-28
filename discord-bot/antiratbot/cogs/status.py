"""/status and the background health check that warns staff when a part of the bot stops working."""
from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands, tasks

from .. import embeds
from ..theme import GREEN, RED, e

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.status")
NAMES = {"scanner": "Scanner", "github": "GitHub", "sandbox": "Sandbox"}


def _dur(seconds: float) -> str:
    s = int(seconds)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, _ = divmod(s, 60)
    return (f"{d}d " if d else "") + f"{h}h {m}m"


class Status(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        self.state: dict[str, tuple[bool, str]] = {}
        self.checked = 0.0
        self.loop.start()

    def cog_unload(self) -> None:
        self.loop.cancel()

    async def collect(self) -> dict[str, tuple[bool, str]]:
        sc = self.bot.scanner
        out: dict[str, tuple[bool, str]] = {}
        out["scanner"] = (sc.available(), f"AntiRat {sc.installed_version or '?'} · rules v{sc.blocklist_rules or '?'}"
                          if sc.available() else "Java or scanner jar missing")
        try:
            assert self.bot.http_session is not None
            async with self.bot.http_session.get("https://api.github.com/rate_limit") as r:
                out["github"] = (r.status == 200, "reachable" if r.status == 200 else f"HTTP {r.status}")
        except Exception as ex:
            out["github"] = (False, f"not reachable ({type(ex).__name__})")
        if self.bot.cfg.sandbox_enabled:
            ok, why = await self.bot.sandbox.recheck()
            out["sandbox"] = (ok, why)
        self.checked = time.time()
        return out

    @tasks.loop(minutes=5)
    async def loop(self) -> None:
        new = await self.collect()
        if self.state:
            for key, (ok, why) in new.items():
                old = self.state.get(key)
                if old is not None and old[0] != ok:
                    title = f"{e('online')} {NAMES[key]} is working again" if ok else f"{e('offline')} {NAMES[key]} stopped working"
                    for guild in self.bot.guilds:
                        await self.bot.log_to(guild, "modlog", embeds.log_embed(title, why, GREEN if ok else RED))
        self.state = new

    @loop.before_loop
    async def _wait(self) -> None:
        await self.bot.wait_until_ready()

    @app_commands.command(name="status", description="Is everything working? Scanner, sandbox, GitHub, VirusTotal")
    async def status_cmd(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(thinking=True)
        state = await self.collect()
        self.state = state
        all_ok = all(ok for ok, _ in state.values())
        em = discord.Embed(colour=GREEN if all_ok else RED,
                           title=f"{e('eye')}  Status - {'all systems working' if all_ok else 'something is down'}")

        def line(key: str, label: str, icon: str) -> None:
            if key not in state:
                return
            ok, why = state[key]
            em.add_field(name=f"{e(icon)} {label}", value=f"{e('online' if ok else 'offline')} {why[:200]}", inline=False)

        em.add_field(name=f"{e('server')} Bot", value=f"{e('online')} {round(self.bot.latency * 1000)} ms · up "
                                                      f"{_dur(time.time() - self.bot.started)}", inline=False)
        line("scanner", "Scanner", "scan")
        line("sandbox", "Sandbox", "sandbox")
        if not self.bot.cfg.sandbox_enabled:
            em.add_field(name=f"{e('sandbox')} Sandbox", value=f"{e('offline')} not enabled", inline=False)
        elif self.bot.sandbox.position():
            em.add_field(name=f"{e('queue')} Sandbox queue", value=f"{self.bot.sandbox.position()} job(s)", inline=True)
        line("github", "GitHub (updates, reports)", "code")
        em.add_field(name=f"{e('radar')} VirusTotal",
                     value=f"{e('online')} enabled" if self.bot.virustotal.enabled else f"{e('offline')} no API key",
                     inline=True)
        em.add_field(name=f"{e('link')} Link scan",
                     value=f"{e('online')} on" if self.bot.cfg.link_scan else f"{e('offline')} off", inline=True)
        em.set_footer(text="Checked just now · staff get a message in the mod log when something changes")
        await interaction.followup.send(embed=em)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Status(bot))
