"""Newer Discord API fields the library does not send yet, and user-install settings.

* File type filter (``file_types``) on ATTACHMENT options and File Upload components: the file picker only offers
  matching files. Discord only checks the extension, so the bot still checks every file itself.
* User install: chosen commands can also be used in DMs, group DMs and servers without the bot. Needs "User Install"
  switched on in the Developer Portal (Installation); if Discord refuses, the bot syncs without it and logs why.
"""
from __future__ import annotations

import logging
import types
from typing import Any, Iterable

import discord
from discord import app_commands

log = logging.getLogger("antirat.api")

# default upload limit for users, bots, webhooks and interaction responses (raised from 10 MiB, Sep 2026)
DISCORD_UPLOAD_MB = 20

# extensions the picker offers for mod files ("*.jar.disabled" ends in ".disabled")
JAR_TYPES = [".jar", ".disabled"]

# command name -> {option name: file types}
FILE_TYPES: dict[str, dict[str, list[str]]] = {
    "scan": {"file": JAR_TYPES},
    "sandbox": {"file": JAR_TYPES},
}

# commands that also work as a user-installed app (DMs, group DMs, servers without the bot)
USER_INSTALL = ("scan", "scan-url", "sandbox", "Scan with AntiRat", "hash", "hacked", "about", "download", "invite",
                "help")


def add_file_types(command: app_commands.Command | app_commands.ContextMenu, by_option: dict[str, list[str]]) -> None:
    """Adds ``file_types`` to the given ATTACHMENT options when the command is sent to Discord."""
    original = command.to_dict

    def to_dict(self, tree, _original=original):  # noqa: ANN001 - same signature as the library
        data = _original(tree)
        for opt in data.get("options") or []:
            types_ = by_option.get(opt.get("name", ""))
            if types_ and opt.get("type") == discord.AppCommandOptionType.attachment.value:
                opt["file_types"] = list(types_)[:10]
        return data
    command.to_dict = types.MethodType(to_dict, command)  # type: ignore[method-assign]


class FilteredFileUpload(discord.ui.FileUpload):
    """File Upload component (modals) with a file type filter."""

    def __init__(self, *, file_types: Iterable[str] = JAR_TYPES, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.file_types = list(file_types)[:10]

    def to_component_dict(self):  # type: ignore[override]
        data = dict(super().to_component_dict())
        if self.file_types:
            data["file_types"] = self.file_types
        return data  # type: ignore[return-value]


def set_user_install(commands: Iterable[app_commands.Command | app_commands.ContextMenu | app_commands.Group],
                     enabled: bool) -> int:
    """Marks the commands as usable in servers and (enabled) as a user-installed app in DMs and group DMs too."""
    count = 0
    for cmd in commands:
        if cmd.name not in USER_INSTALL:
            continue
        if enabled:
            cmd.allowed_installs = app_commands.AppInstallationType(guild=True, user=True)
            cmd.allowed_contexts = app_commands.AppCommandContext(guild=True, dm_channel=True, private_channel=True)
            count += 1
        else:
            cmd.allowed_installs = None
            cmd.allowed_contexts = None
    return count


def apply(tree: app_commands.CommandTree) -> None:
    """File type filters on every command that has them configured."""
    for cmd in tree.get_commands():
        if cmd.name in FILE_TYPES and not isinstance(cmd, app_commands.Group):
            add_file_types(cmd, FILE_TYPES[cmd.name])


def bot_present(client: discord.Client, interaction: discord.Interaction) -> bool:
    """Can the bot itself post in this channel later (sandbox reports)? Not where it only runs as a user-installed
    app: servers without the bot and DMs between other people."""
    if interaction.guild_id:
        return client.get_guild(interaction.guild_id) is not None
    ctx = interaction.context
    return bool(ctx is not None and ctx.dm_channel)


def guild_of(client: discord.Client, interaction: discord.Interaction) -> discord.Guild | None:
    """The server, if the bot is a member there (user installs only give a partial server)."""
    return client.get_guild(interaction.guild_id) if interaction.guild_id else None
