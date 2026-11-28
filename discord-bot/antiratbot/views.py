"""Buttons and forms. All of them keep working after a bot restart (persistent / dynamic custom ids)."""
from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING

import discord

from .theme import partial

if TYPE_CHECKING:
    from .bot import AntiRatBot

log = logging.getLogger("antirat.views")

SHA256 = re.compile(r"^[0-9a-f]{64}$")
SHA1 = re.compile(r"^[0-9a-f]{40}$")


def bot_of(interaction: discord.Interaction) -> "AntiRatBot":
    return interaction.client  # type: ignore[return-value]


# ------------------------------------------------------------------------------------ onboarding

class VerifyView(discord.ui.View):
    def __init__(self) -> None:
        super().__init__(timeout=None)

    @discord.ui.button(label="Verify", style=discord.ButtonStyle.success, custom_id="ar:verify")
    async def verify(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await bot_of(interaction).community_verify(interaction)


class RolesView(discord.ui.View):
    def __init__(self) -> None:
        super().__init__(timeout=None)
        self.release.emoji = partial("update")
        self.rules.emoji = partial("rat")

    @discord.ui.button(label="Release Pings", style=discord.ButtonStyle.secondary, custom_id="ar:role:release_pings")
    async def release(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await bot_of(interaction).community_toggle_role(interaction, "release_pings")

    @discord.ui.button(label="Rule Update Pings", style=discord.ButtonStyle.secondary, custom_id="ar:role:rule_pings")
    async def rules(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await bot_of(interaction).community_toggle_role(interaction, "rule_pings")


class HelpTicketView(discord.ui.View):
    """Panel button in #i-got-ratted: opens a private thread with the moderators."""

    def __init__(self) -> None:
        super().__init__(timeout=None)
        self.open.emoji = partial("ticket")

    @discord.ui.button(label="Get private help", style=discord.ButtonStyle.danger, custom_id="ar:ticket:open")
    async def open(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await bot_of(interaction).get_cog("Community").open_ticket(interaction)  # type: ignore[union-attr]


class ChecklistButton(discord.ui.DynamicItem[discord.ui.Button], template=r"ar:chk:(?P<step>[0-9])"):
    def __init__(self, step: int) -> None:
        super().__init__(discord.ui.Button(label=f"Step {step + 1}", style=discord.ButtonStyle.secondary,
                                           custom_id=f"ar:chk:{step}", emoji=partial("uncheck")))
        self.step = step

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(int(match["step"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        await bot_of(interaction).get_cog("Community").toggle_step(interaction, self.step)  # type: ignore[union-attr]


class CloseTicketButton(discord.ui.DynamicItem[discord.ui.Button], template=r"ar:ticket:close"):
    def __init__(self) -> None:
        super().__init__(discord.ui.Button(label="Close", style=discord.ButtonStyle.secondary,
                                           custom_id="ar:ticket:close", emoji=partial("lock")))

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls()

    async def callback(self, interaction: discord.Interaction) -> None:
        await bot_of(interaction).get_cog("Community").close_ticket(interaction)  # type: ignore[union-attr]


def checklist_view(steps: int, done: set[int] | None = None) -> discord.ui.View:
    v = discord.ui.View(timeout=None)
    for i in range(steps):
        b = ChecklistButton(i)
        if done and i in done:
            b.item.emoji = partial("check")
            b.item.style = discord.ButtonStyle.success
        v.add_item(b)
    v.add_item(CloseTicketButton())
    return v


# -------------------------------------------------------------------------------------- scan result

class SandboxButton(discord.ui.DynamicItem[discord.ui.Button], template=r"ar:sbx:(?P<sha>[0-9a-f]{64})"):
    def __init__(self, sha: str) -> None:
        super().__init__(discord.ui.Button(label="Run in sandbox", style=discord.ButtonStyle.primary,
                                           custom_id=f"ar:sbx:{sha}", emoji=partial("sandbox")))
        self.sha = sha

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(match["sha"])

    async def callback(self, interaction: discord.Interaction) -> None:
        await bot_of(interaction).sandbox_from_button(interaction, self.sha)


class ReportButton(discord.ui.DynamicItem[discord.ui.Button], template=r"ar:rep:(?P<sha>[0-9a-f]{64})"):
    def __init__(self, sha: str) -> None:
        super().__init__(discord.ui.Button(label="Report", style=discord.ButtonStyle.danger,
                                           custom_id=f"ar:rep:{sha}", emoji=partial("report")))
        self.sha = sha

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(match["sha"])

    async def callback(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_modal(ReportModal(sha256=self.sha))


def scan_view(sha256: str, sandbox: bool, report: bool = True, community: str = "") -> discord.ui.View:
    """community: invite of the AntiRat server, shown in other servers (public mode)."""
    v = discord.ui.View(timeout=None)
    if sha256:
        v.add_item(discord.ui.Button(label="VirusTotal", style=discord.ButtonStyle.link,
                                     url=f"https://www.virustotal.com/gui/file/{sha256}", emoji=partial("hash")))
        if sandbox:
            v.add_item(SandboxButton(sha256))
        if report:
            v.add_item(ReportButton(sha256))
    if community:
        v.add_item(discord.ui.Button(label="AntiRat Discord", style=discord.ButtonStyle.link, url=community,
                                     emoji=partial("invite")))
    return v


# ------------------------------------------------------------------------------------------ report

class ReportModal(discord.ui.Modal, title="Report a rat"):
    mod = discord.ui.TextInput(label="Mod name", placeholder="e.g. FreeSkyblockMoney 2.1", max_length=100)
    link = discord.ui.TextInput(label="Where did you find it?", placeholder="Link, YouTube video, Discord server…",
                                required=False, max_length=300)
    sha = discord.ui.TextInput(label="SHA-256 of the jar (optional)", required=False, min_length=0, max_length=64,
                               placeholder="AntiRat > Export report shows it")
    details = discord.ui.TextInput(label="What happened?", style=discord.TextStyle.paragraph, required=False,
                                   max_length=1500, placeholder="What did the mod do, how did you notice?")

    def __init__(self, sha256: str = "", attachment: discord.Attachment | None = None) -> None:
        super().__init__()
        if sha256:
            self.sha.default = sha256
        self.attachment = attachment

    async def on_submit(self, interaction: discord.Interaction) -> None:
        sha = self.sha.value.strip().lower()
        if sha and not (SHA256.match(sha) or SHA1.match(sha)):
            await interaction.response.send_message("That SHA-256 doesn't look right (64 hex characters).",
                                                    ephemeral=True)
            return
        await bot_of(interaction).report_submit(interaction, {
            "mod": self.mod.value.strip(), "link": self.link.value.strip(), "sha256": sha,
            "details": self.details.value.strip(),
        }, self.attachment)


class ReviewButton(discord.ui.DynamicItem[discord.ui.Button],
                   template=r"ar:rv:(?P<action>confirm|reject|info):(?P<reporter>\d+)"):
    LABELS = {"confirm": ("Confirm rat", discord.ButtonStyle.danger, "danger"),
              "reject": ("Clean / false alarm", discord.ButtonStyle.success, "safe"),
              "info": ("Needs info", discord.ButtonStyle.secondary, "warn")}

    def __init__(self, action: str, reporter: int) -> None:
        label, style, icon = self.LABELS[action]
        super().__init__(discord.ui.Button(label=label, style=style, custom_id=f"ar:rv:{action}:{reporter}",
                                           emoji=partial(icon)))
        self.action = action
        self.reporter = reporter

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(match["action"], int(match["reporter"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        await bot_of(interaction).report_review(interaction, self.action, self.reporter)


def review_view(reporter: int) -> discord.ui.View:
    v = discord.ui.View(timeout=None)
    for action in ("confirm", "reject", "info"):
        v.add_item(ReviewButton(action, reporter))
    return v


# ------------------------------------------------------------------------------------------ reviews

class ReviewRequestButton(discord.ui.DynamicItem[discord.ui.Button],
                          template=r"ar:vr:(?P<action>approve|approvedev|reject|info):(?P<user>\d+)"):
    LABELS = {"approve": ("Approve", discord.ButtonStyle.success, "reviewed"),
              "approvedev": ("Approve + developer role", discord.ButtonStyle.success, "partner"),
              "reject": ("Reject", discord.ButtonStyle.danger, "danger"),
              "info": ("Needs info", discord.ButtonStyle.secondary, "warn")}

    def __init__(self, action: str, user: int) -> None:
        label, style, icon = self.LABELS[action]
        super().__init__(discord.ui.Button(label=label, style=style, custom_id=f"ar:vr:{action}:{user}",
                                           emoji=partial(icon)))
        self.action = action
        self.user = user

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(match["action"], int(match["user"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        await bot_of(interaction).get_cog("Verify").decide(interaction, self.action, self.user)  # type: ignore[union-attr]


def review_request_view(user: int, developer: bool) -> discord.ui.View:
    v = discord.ui.View(timeout=None)
    for action in ("approve", "approvedev", "reject", "info"):
        if action == "approvedev" and not developer:
            continue
        v.add_item(ReviewRequestButton(action, user))
    return v


def link_view(*links: tuple[str, str, str]) -> discord.ui.View:
    """links: (label, url, emoji key)"""
    v = discord.ui.View(timeout=None)
    for label, url, icon in links:
        v.add_item(discord.ui.Button(label=label, url=url, style=discord.ButtonStyle.link, emoji=partial(icon) or None))
    return v
