"""Reviews: /verify-request, reviewer decisions, /revoke and /trusted-dev.

A review covers one exact file (SHA-256). Approving creates a GitHub issue labelled "verified"; the
rules-update workflow adds the file to the signed reviewed list, and the updates cog announces it in
#reviewed-mods once it is live. The bot never edits the rules itself.
"""
from __future__ import annotations

import base64
import logging
import re
from typing import TYPE_CHECKING, Any

import discord
from discord import app_commands
from discord.ext import commands

from .. import embeds
from ..theme import GREEN, RED, YELLOW, clip, code, e
from ..views import review_request_view

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.verify")

TAG = {"pending": "Pending review", "approve": "Reviewed", "approvedev": "Reviewed", "reject": "Rejected",
       "info": "Needs info"}
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SLUG = re.compile(r"^[A-Za-z0-9_.\-]{2,64}$")
DEVS_PATH = "src/main/rules/trusted-developers.txt"


def _field(embed: discord.Embed, name: str) -> str:
    return next((f.value for f in embed.fields if f.name == name), "").strip()


class Verify(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    # ------------------------------------------------------------------------------------ helpers
    def _maintainer(self, member: discord.abc.User) -> bool:
        if not isinstance(member, discord.Member):
            return False
        if member.guild_permissions.administrator:
            return True
        rid = self.bot.store.role_id(member.guild.id, "maintainer")
        return any(r.id == rid for r in member.roles)

    def _home_only(self, interaction: discord.Interaction) -> bool:
        return self.bot.is_home(interaction.guild) or not self.bot.cfg.guild_id

    async def _github(self, method: str, path: str, **kwargs: Any) -> tuple[int, Any]:
        cfg = self.bot.cfg
        session = self.bot.http_session
        assert session is not None
        headers = {"Authorization": f"Bearer {cfg.github_token}", "Accept": "application/vnd.github+json"}
        async with session.request(method, f"https://api.github.com/repos/{cfg.github_repo}{path}",
                                   headers=headers, **kwargs) as r:
            try:
                data = await r.json(content_type=None)
            except Exception:
                data = None
            return r.status, data

    async def _labelled_issue(self, title: str, body: str, label: str) -> str:
        """Creates an issue, then adds the label separately - that fires the "labeled" event of the workflow."""
        if not self.bot.cfg.github_token:
            return (f"{e('warn')} No GitHub token configured - open an issue with the SHA-256 and label it "
                    f"`{label}` yourself.")
        try:
            status, issue = await self._github("POST", "/issues", json={"title": title[:200], "body": body,
                                                                          "labels": ["verify-request"]})
            if status >= 300:
                status, issue = await self._github("POST", "/issues", json={"title": title[:200], "body": body})
            if status >= 300:
                return f"{e('warn')} GitHub issue failed: HTTP {status}"
            status, _ = await self._github("POST", f"/issues/{issue['number']}/labels", json={"labels": [label]})
            if status >= 300:
                return f"{e('warn')} Issue {issue['html_url']} created, but labelling failed (HTTP {status})"
            return f"{e('safe')} GitHub: {issue['html_url']} - the rules update starts automatically"
        except Exception as ex:
            return f"{e('warn')} GitHub issue failed: {ex}"

    # ------------------------------------------------------------------------------- /verify-request
    @app_commands.command(name="verify-request", description="Ask the AntiRat team to review a mod file "
                                                               "(★ in AntiRat, no false alarms)")
    @app_commands.describe(file="The exact .jar to review", link="Official download page (Modrinth, GitHub, "
                           "CurseForge)", developer="Are you the developer of this mod?",
                           notes="Anything the reviewers should know (e.g. why a finding is legitimate)")
    @app_commands.checks.cooldown(3, 3600.0, key=lambda i: i.user.id)
    @app_commands.guild_only()
    async def request_cmd(self, interaction: discord.Interaction, file: discord.Attachment, link: str,
                          developer: bool = False, notes: str | None = None) -> None:
        if not file.filename.lower().endswith(".jar"):
            await interaction.response.send_message(f"{e('warn')} Please attach the `.jar` file.", ephemeral=True)
            return
        if not link.startswith("https://"):
            await interaction.response.send_message(f"{e('warn')} Please give the official download page as an "
                                                    f"`https://` link.", ephemeral=True)
            return
        forum = self.bot.channel_or_home(interaction.guild, "reviews")
        if not isinstance(forum, (discord.ForumChannel, discord.TextChannel)):
            await interaction.response.send_message(f"{e('warn')} Review requests are not set up here. Join the "
                                                    f"AntiRat Discord: {self.bot.cfg.community_invite}", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        scan_cog = self.bot.get_cog("Scan")
        try:
            from .scan import scan_ctx
            scan, path = await scan_cog.scan_attachment(  # type: ignore[union-attr]
                file, scan_ctx(interaction.user, interaction.channel, "review request"))
        except Exception as ex:
            await interaction.followup.send(embed=embeds.scan_error_embed(file.filename, str(ex)), ephemeral=True)
            return
        if scan.blocklisted:
            await interaction.followup.send(embeds=[discord.Embed(
                colour=RED, title=f"{e('danger')}  Not possible",
                description="This file is on the AntiRat blocklist - it can't be reviewed. If you believe this is a "
                            "mistake, contact the team on the AntiRat Discord."),
                embeds.scan_embed(scan, interaction.user, self.bot.user)], ephemeral=True)
            return
        if scan.reviewed:
            await interaction.followup.send(embed=embeds.scan_embed(scan, interaction.user, self.bot.user),
                                            ephemeral=True)
            return

        data = {"mod": scan.name or file.filename, "mod_id": scan.mod_id, "version": scan.version,
                "link": link.strip()[:300], "developer": developer, "notes": (notes or "").strip()[:1000],
                "sha256": scan.sha256, "sha1": scan.sha1}
        origin = "" if self.bot.is_home(interaction.guild) else (interaction.guild.name if interaction.guild else "")
        req = embeds.review_request_embed(data, interaction.user, scan, origin)
        view = review_request_view(interaction.user.id, developer)
        title = clip(f"{data['mod']} {data['version']}".strip(), 90)
        try:
            if isinstance(forum, discord.ForumChannel):
                tag = discord.utils.get(forum.available_tags, name=TAG["pending"])
                created = await forum.create_thread(
                    name=title, embeds=[req, embeds.scan_embed(scan, interaction.user, self.bot.user)], view=view,
                    applied_tags=[tag] if tag else [], allowed_mentions=discord.AllowedMentions.none())
                thread: discord.abc.Messageable = created.thread
                link_out = created.thread.jump_url
            else:
                msg = await forum.send(embeds=[req, embeds.scan_embed(scan, interaction.user, self.bot.user)],
                                       view=view)
                thread = await msg.create_thread(name=title)
                link_out = thread.jump_url  # type: ignore[union-attr]
        except discord.HTTPException as ex:
            await interaction.followup.send(f"{e('warn')} Could not create the request: {ex.text}", ephemeral=True)
            return

        # Dynamic check for the reviewers (no rate limit - every request gets one run)
        if self.bot.sandbox.enabled and scan.loader in ("fabric", "quilt", ""):
            await scan_cog.enqueue(path, data["mod"], interaction.user, thread,  # type: ignore[union-attr]
                                   source="review request")
        self.bot.store.incr("stats", "review_requests")
        where = link_out if self.bot.is_home(forum.guild) and self.bot.is_home(interaction.guild) else (
            f"{link_out}\n-# The request is in the AntiRat Discord: {self.bot.cfg.community_invite}")
        await interaction.followup.send(embed=discord.Embed(
            colour=GREEN, title=f"{e('star')}  Review requested",
            description=f"The file was scanned and the request is waiting for a reviewer: {where}\n\n"
                        f"-# Once approved, every AntiRat install shows this exact file with a ★."), ephemeral=True)

    # ------------------------------------------------------------------------------- decisions
    async def decide(self, interaction: discord.Interaction, action: str, requester_id: int) -> None:
        if not self.bot.is_staff(interaction.user):
            await interaction.response.send_message(f"{e('lock')} Only reviewers can decide.", ephemeral=True)
            return
        msg = interaction.message
        if msg is None or not msg.embeds:
            await interaction.response.send_message("Request message not found.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        req = msg.embeds[0]
        mod = _field(req, "Mod")
        version = _field(req, "Version")
        sha = _field(req, "SHA-256").strip("`")
        sha1 = _field(req, "SHA-1").strip("`")
        page = _field(req, "Official page")
        if not SHA256.match(sha):
            await interaction.followup.send(f"{e('warn')} No valid SHA-256 in this request.", ephemeral=True)
            return

        status_text = {"approve": (GREEN, f"{e('reviewed')} **Reviewed** by {interaction.user.mention}"),
                       "approvedev": (GREEN, f"{e('reviewed')} **Reviewed** by {interaction.user.mention} "
                                             f"(+ developer role)"),
                       "reject": (RED, f"{e('danger')} **Rejected** by {interaction.user.mention}"),
                       "info": (YELLOW, f"{e('warn')} **More information needed** - {interaction.user.mention}")}
        colour, text = status_text[action]
        new = req.copy()
        new.colour = colour
        for i, f in enumerate(new.fields):
            if f.name == "Status":
                new.set_field_at(i, name="Status", value=text, inline=False)

        notes: list[str] = []
        guild = interaction.guild
        if action in ("approve", "approvedev"):
            name_id = re.match(r"(.*?)\s*\(`([^`]*)`\)\s*$", mod)
            mod_name, mod_id = (name_id.group(1), name_id.group(2)) if name_id else (mod, "")
            body = (f"Reviewed on Discord by **{interaction.user.display_name}**.\n\n"
                    f"**Mod:** {mod_name} (`{mod_id}`)\n**Version:** {version}\n"
                    f"**SHA-256:** `{sha}`\n" + (f"**SHA-1:** `{sha1}`\n" if sha1 else "") +
                    f"**Official page:** {page}\n")
            notes.append(await self._labelled_issue(f"[review] {mod_name} {version}".strip(), body, "verified"))
            if action == "approvedev" and guild is not None:
                role = self.bot.role(guild, "verified_dev")
                member = guild.get_member(requester_id)
                if role and member and role not in member.roles:
                    try:
                        await member.add_roles(role, reason="Developer of a reviewed mod")
                        notes.append(f"{e('partner')} {member.mention} is now a **{role.name}**")
                    except discord.HTTPException:
                        pass
        keep = action == "info"
        await msg.edit(embeds=[new, *msg.embeds[1:]],
                       view=review_request_view(requester_id, _field(req, "Developer").startswith("Yes"))
                       if keep else None)

        thread = interaction.channel
        if isinstance(thread, discord.Thread):
            parent = thread.parent
            if isinstance(parent, discord.ForumChannel):
                tag = discord.utils.get(parent.available_tags, name=TAG[action])
                if tag:
                    try:
                        await thread.edit(applied_tags=[tag], archived=False)
                    except discord.HTTPException:
                        pass
            reply = {
                "approve": f"<@{requester_id}> {e('reviewed')} approved! The file is added to the signed reviewed "
                           f"list in a few minutes and announced in #reviewed-mods.",
                "reject": f"<@{requester_id}> the reviewers did not approve this file. Ask here if you want to "
                          f"know why.",
                "info": f"<@{requester_id}> the reviewers need more information - please answer in this thread.",
            }
            reply["approvedev"] = reply["approve"]
            await thread.send(reply[action] + ("\n" + "\n".join(notes) if notes else ""),
                              allowed_mentions=discord.AllowedMentions(users=True))
            if action != "info":
                try:
                    await thread.edit(locked=True)
                except discord.HTTPException:
                    pass
        await self.bot.log_to(guild, "modlog", embeds.log_embed(
            f"{e('star')} Review decided", f"{interaction.user.mention}: **{TAG[action]}** - {mod}\n`{sha}`"
            + ("\n" + "\n".join(notes) if notes else "")))
        await interaction.followup.send(f"Done: **{TAG[action]}**" + ("\n" + "\n".join(notes) if notes else ""),
                                        ephemeral=True)

    # ------------------------------------------------------------------------------- /revoke
    @app_commands.command(name="revoke", description="Staff: remove a file from the reviewed list")
    @app_commands.describe(sha256="SHA-256 of the reviewed file", reason="Why (shown in the GitHub issue)",
                           rat="Also put it on the blocklist (confirmed malicious)")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.guild_only()
    async def revoke_cmd(self, interaction: discord.Interaction, sha256: str, reason: str, rat: bool = False) -> None:
        if not self.bot.is_staff(interaction.user) or not self._home_only(interaction):
            await interaction.response.send_message(f"{e('lock')} Only AntiRat staff can do this.", ephemeral=True)
            return
        sha = sha256.strip().lower()
        if not SHA256.match(sha):
            await interaction.response.send_message(f"{e('warn')} That is not a SHA-256.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        trusted = await self.bot.scanner.trusted()
        entry = trusted.get(sha, {})
        body = (f"Revoked on Discord by **{interaction.user.display_name}**.\n\n"
                f"**Mod:** {entry.get('modId', '?')} {entry.get('version', '')}\n**SHA-256:** `{sha}`\n\n"
                f"**Reason:** {clip(reason, 1500)}\n")
        notes = [await self._labelled_issue(f"[revoke] {entry.get('modId', sha[:12])}", body,
                                            "confirmed-rat" if rat else "revoke")]
        await self.bot.log_to(interaction.guild, "modlog", embeds.log_embed(
            f"{e('revoke')} Review revoked", f"{interaction.user.mention}: `{sha}`\n{clip(reason, 500)}"
            + (" · **blocklisted**" if rat else "") + "\n" + "\n".join(notes), RED))
        if entry:
            ch = self.bot.channel(interaction.guild, "verified") if interaction.guild else None
            if isinstance(ch, discord.TextChannel):
                em = discord.Embed(colour=RED, title=f"{e('revoke')}  Review revoked: {clip(entry.get('modId', '?'), 60)} "
                                                     f"{clip(entry.get('version', ''), 40)}",
                                   description=f"{code(sha)}\n{clip(reason, 500)}"
                                               + ("\n\n**This file is malicious - delete it.**" if rat else ""))
                try:
                    await ch.send(embed=em)
                except discord.HTTPException:
                    pass
        await interaction.followup.send("\n".join(notes), ephemeral=True)

    # ------------------------------------------------------------------------------- /trusted-dev
    trusted_dev = app_commands.Group(name="trusted-dev", description="Maintainers: trusted developers (auto-reviews)",
                                     default_permissions=discord.Permissions(administrator=True), guild_only=True)

    async def _devs_file(self) -> tuple[list[str], str | None, str]:
        """(lines, blob sha, error)"""
        if not self.bot.cfg.github_token:
            return [], None, "No GitHub token configured (needs Contents: Read and write)."
        status, data = await self._github("GET", f"/contents/{DEVS_PATH}", params={"ref": "main"})
        if status == 404:
            return [], None, ""
        if status >= 300 or not isinstance(data, dict):
            return [], None, f"GitHub: HTTP {status}"
        text = base64.b64decode(data.get("content", "")).decode("utf-8")
        return text.splitlines(), data.get("sha"), ""

    async def _save_devs(self, lines: list[str], sha: str | None, message: str) -> str:
        payload: dict[str, Any] = {"message": message, "branch": "main",
                                   "content": base64.b64encode(("\n".join(lines) + "\n").encode()).decode()}
        if sha:
            payload["sha"] = sha
        status, _ = await self._github("PUT", f"/contents/{DEVS_PATH}", json=payload)
        if status >= 300:
            return f"{e('warn')} GitHub: HTTP {status} (the token needs Contents: Read and write)"
        return ""

    @staticmethod
    def _projects(lines: list[str]) -> list[str]:
        return [l.split("#", 1)[0].strip() for l in lines if l.split("#", 1)[0].strip()]

    @trusted_dev.command(name="list", description="Show the trusted developers' Modrinth projects")
    async def dev_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)
        lines, _, err = await self._devs_file()
        if err:
            await interaction.followup.send(f"{e('warn')} {err}", ephemeral=True)
            return
        await interaction.followup.send(embed=embeds.trusted_devs_embed(self._projects(lines), self.bot.user),
                                        ephemeral=True)

    @trusted_dev.command(name="add", description="Auto-review new Modrinth files of this project")
    @app_commands.describe(project="Modrinth project slug or id", note="Who the developer is, since when")
    async def dev_add(self, interaction: discord.Interaction, project: str, note: str) -> None:
        if not self._maintainer(interaction.user) or not self._home_only(interaction):
            await interaction.response.send_message(f"{e('lock')} Maintainers only.", ephemeral=True)
            return
        project = project.strip()
        if not SLUG.match(project):
            await interaction.response.send_message(f"{e('warn')} That is not a Modrinth slug or id.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        session = self.bot.http_session
        assert session is not None
        async with session.get(f"https://api.modrinth.com/v2/project/{project}") as r:
            if r.status != 200:
                await interaction.followup.send(f"{e('warn')} Modrinth doesn't know `{project}`.", ephemeral=True)
                return
            info = await r.json()
        slug = info.get("slug", project)
        lines, sha, err = await self._devs_file()
        if err:
            await interaction.followup.send(f"{e('warn')} {err}", ephemeral=True)
            return
        if slug in {p.split("|")[0].strip() for p in self._projects(lines)}:
            await interaction.followup.send(f"{e('partner')} `{slug}` is already a trusted developer.", ephemeral=True)
            return
        clean_note = re.sub(r"[\r\n|#]", " ", note)[:120]
        lines.append(f"{slug}|{clean_note} (added by {interaction.user.display_name})")
        fail = await self._save_devs(lines, sha, f"Trusted developers: add {slug}")
        if fail:
            await interaction.followup.send(fail, ephemeral=True)
            return
        await self.bot.log_to(interaction.guild, "modlog", embeds.log_embed(
            f"{e('partner')} Trusted developer added", f"{interaction.user.mention}: **{info.get('title', slug)}** "
            f"(`{slug}`) - {clean_note}"))
        await interaction.followup.send(f"{e('partner')} **{info.get('title', slug)}** is now a trusted developer. "
                                        f"New Modrinth files are checked once a day.", ephemeral=True)

    @trusted_dev.command(name="remove", description="Stop auto-reviewing this project (e.g. account compromised)")
    @app_commands.describe(project="Modrinth project slug")
    async def dev_remove(self, interaction: discord.Interaction, project: str) -> None:
        if not self._maintainer(interaction.user) or not self._home_only(interaction):
            await interaction.response.send_message(f"{e('lock')} Maintainers only.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        lines, sha, err = await self._devs_file()
        if err:
            await interaction.followup.send(f"{e('warn')} {err}", ephemeral=True)
            return
        target = project.strip().lower()
        kept = [l for l in lines if l.split("#", 1)[0].split("|")[0].strip().lower() != target]
        if len(kept) == len(lines):
            await interaction.followup.send(f"{e('warn')} `{project}` is not on the list.", ephemeral=True)
            return
        fail = await self._save_devs(kept, sha, f"Trusted developers: remove {target}")
        if fail:
            await interaction.followup.send(fail, ephemeral=True)
            return
        await self.bot.log_to(interaction.guild, "modlog", embeds.log_embed(
            f"{e('revoke')} Trusted developer removed", f"{interaction.user.mention}: `{target}`", RED))
        await interaction.followup.send(f"{e('revoke')} `{target}` removed. Already reviewed files stay reviewed - "
                                        f"use `/revoke` for files you no longer trust.", ephemeral=True)

    async def cog_app_command_error(self, interaction: discord.Interaction, error: app_commands.AppCommandError):
        if isinstance(error, app_commands.CommandOnCooldown):
            msg = f"{e('queue')} You can send 3 review requests per hour - try again in {error.retry_after / 60:.0f} min."
        else:
            log.exception("command error", exc_info=error)
            msg = f"{e('warn')} Something went wrong: {error}"
        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Verify(bot))
