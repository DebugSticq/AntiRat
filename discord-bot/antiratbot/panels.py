"""Info panel with buttons: check a mod (upload form), how it works, report a rat, "I got ratted".

The buttons keep working after a restart (dynamic custom ids). The same buttons sit under the welcome and scan
panels from /setup; /panel posts the full card in any channel (handy in servers without the AntiRat layout).
"""
from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING

import discord

from . import apiextras, embeds, i18n, results
from .apiextras import DISCORD_UPLOAD_MB
from .theme import BLUE, BRAND, e, partial
from .views import ReportModal

if TYPE_CHECKING:
    from .bot import AntiRatBot

log = logging.getLogger("antirat.panels")


def _bot(interaction: discord.Interaction) -> "AntiRatBot":
    return interaction.client  # type: ignore[return-value]


class ScanModal(discord.ui.Modal):
    """Upload form: the result is only shown to the person who sent it."""

    def __init__(self, lang: str = "en") -> None:
        super().__init__(title=i18n.word("Check a mod", lang))
        # the file picker only offers .jar files (Discord checks the name only - the bot still checks the file)
        self.upload = apiextras.FilteredFileUpload(custom_id="ar:scanfile", max_values=1)
        self.add_item(discord.ui.Label(text=i18n.word("Mod file (.jar)", lang),
                                       description=i18n.tr("Only you will see the result.", lang),
                                       component=self.upload))

    async def on_submit(self, interaction: discord.Interaction) -> None:
        bot = _bot(interaction)
        scan = bot.get_cog("Scan")
        files = list(self.upload.values)
        if not files or not files[0].filename.lower().endswith((".jar", ".jar.disabled")):
            await interaction.response.send_message(f"{e('warn')} " + (i18n.tr("Please choose a `.jar` file.",
                                                    i18n.lang_of(bot, interaction.guild)) or ""), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        from .cogs.scan import scan_ctx
        att = files[0]
        try:
            result, path = await scan.scan_attachment(att, scan_ctx(interaction.user, interaction.channel, "panel"))  # type: ignore[union-attr]
        except Exception as ex:
            await interaction.followup.send(view=scan.error_view(att.filename, str(ex), interaction.guild), ephemeral=True)  # type: ignore[union-attr]
            return
        view, atts = await scan.result_view(result, interaction.user, path, interaction.guild)  # type: ignore[union-attr]
        await interaction.followup.send(view=view, files=results.as_files(atts), ephemeral=True)


def how_embed(sandbox: bool, max_mb: int) -> discord.Embed:
    em = discord.Embed(colour=BLUE, title=f"{e('info')}  How AntiRat checks a mod")
    em.add_field(name=f"{e('scan')} 1 · Static scan (seconds)",
                 value="The jar is read, never run: known rats (blocklist), webhooks, Telegram bots, token stealers, "
                       "obfuscation, hidden downloads. Each finding adds points - from the threshold on it's *suspicious*.",
                 inline=False)
    em.add_field(name=f"{e('verified')} 2 · Cross-checks",
                 value="Is this exact file published on Modrinth? Do antivirus engines know it (VirusTotal hash lookup)? "
                       "Was it reviewed by the AntiRat team?", inline=False)
    if sandbox:
        em.add_field(name=f"{e('sandbox')} 3 · Sandbox (minutes)",
                     value="Suspicious mods are started in an isolated, offline Minecraft with fake accounts, fake "
                           "browser data and fake wallets. If the mod steals and sends any of it, we see it.",
                     inline=False)
    em.add_field(name=f"{e('warn')} Good to know",
                 value=f"Upload up to {min(max_mb, DISCORD_UPLOAD_MB)} MB (Discord's limit without Nitro); bigger "
                       f"files up to {max_mb} MB as a download link (`/scan-url`). A clean result is an assessment, not "
                       "a guarantee - only download mods from Modrinth, CurseForge or the author's GitHub.", inline=False)
    return em


class PanelButton(discord.ui.DynamicItem[discord.ui.Button], template=r"ar:pnl:(?P<action>scan|how|report|hacked)"):
    LABELS = {"scan": ("Check a mod", discord.ButtonStyle.primary, "scan"),
              "how": ("How does it work?", discord.ButtonStyle.secondary, "info"),
              "report": ("Report a rat", discord.ButtonStyle.danger, "report"),
              "hacked": ("I got ratted", discord.ButtonStyle.secondary, "help")}

    def __init__(self, action: str, lang: str = "en") -> None:
        label, style, icon = self.LABELS[action]
        super().__init__(discord.ui.Button(label=i18n.word(label, lang), style=style,
                                           custom_id=f"ar:pnl:{action}", emoji=partial(icon)))
        self.action = action

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(match["action"])

    async def callback(self, interaction: discord.Interaction) -> None:
        bot = _bot(interaction)
        lang = i18n.lang_of(bot, interaction.guild)
        if self.action == "scan":
            await interaction.response.send_modal(ScanModal(lang))
        elif self.action == "how":
            em = i18n.localize(how_embed(bot.cfg.sandbox_enabled, bot.cfg.max_jar_mb), lang)
            await interaction.response.send_message(embed=em, ephemeral=True)
        elif self.action == "report":
            await interaction.response.send_modal(ReportModal())
        else:
            await interaction.response.send_message(embed=embeds.hacked_embed(bot.user), ephemeral=True)


PANEL_ITEMS = (PanelButton,)


def buttons_view(lang: str = "en", actions: tuple[str, ...] = ("scan", "how", "report", "hacked")) -> discord.ui.View:
    """The panel buttons under a classic embed panel (welcome / scan panel of /setup)."""
    v = discord.ui.View(timeout=None)
    for a in actions:
        v.add_item(PanelButton(a, lang))
    return v


def info_panel(bot: "AntiRatBot", guild: discord.Guild | None) -> discord.ui.LayoutView:
    lang = i18n.lang_of(bot, guild)
    T = lambda s: i18n.word(s, lang)  # noqa: E731
    c = discord.ui.Container(accent_colour=BRAND)
    head = discord.ui.TextDisplay(
        f"## {e('logo')} AntiRat\n" + T("Protection against rat mods that steal Minecraft and Discord accounts."))
    avatar = bot.user.display_avatar.url if bot.user else None
    c.add_item(discord.ui.Section(head, accessory=discord.ui.Thumbnail(avatar)) if avatar else head)
    c.add_item(discord.ui.Separator())
    steps = [f"{e('scan')} **{T('Check a mod')}** - " + T("drop a .jar here, post a download link, or press the button."),
             f"{e('report')} **{T('Report a rat')}** - " + T("found a malicious mod? Tell us, we put it on the blocklist."),
             f"{e('help')} **{T('I got ratted')}** - " + T("what to do right now, step by step.")]
    if bot.cfg.sandbox_enabled:
        steps.insert(1, f"{e('sandbox')} **{T('Sandbox')}** - " + T("suspicious mods are started in an isolated, offline game with fake accounts."))
    c.add_item(discord.ui.TextDisplay("\n".join(steps)))
    row = discord.ui.ActionRow(*(PanelButton(a, lang) for a in ("scan", "how", "report", "hacked")))
    c.add_item(row)
    c.add_item(discord.ui.TextDisplay(f"-# {T(embeds.DISCLAIMER)}"))
    v = discord.ui.LayoutView(timeout=None)
    v.add_item(c)
    return v
