"""/setup - builds (or repairs) the whole server design from layout.py."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands

from .. import embeds, i18n, layout
from .. import panels as panel_buttons
from ..theme import FALLBACK, GREEN, YELLOW, e
from ..views import HelpTicketView, RolesView, VerifyView, link_view

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.setup")


class Setup(commands.Cog):
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot

    @app_commands.command(name="setup", description="Create or repair the AntiRat server layout (roles, channels, "
                                                     "permissions, AutoMod, info panels)")
    @app_commands.describe(community="Also enable Community features (rules screen, announcement channels)",
                           panels="Post or refresh the info panels (welcome, rules, verify, roles, FAQ …)",
                           automod="Create the AutoMod rules (scams, leaked tokens, spam)")
    @app_commands.default_permissions(administrator=True)
    @app_commands.guild_only()
    async def setup_cmd(self, interaction: discord.Interaction, community: bool = False, panels: bool = True,
                        automod: bool = True) -> None:
        guild = interaction.guild
        assert guild is not None
        if self.bot.cfg.public_mode and not self.bot.is_home(guild):
            await interaction.response.send_message(
                f"{e('lock')} `/setup` builds the AntiRat community server and only runs there. In your server the "
                f"bot works without setup: drop a `.jar` or use `/scan`.", ephemeral=True)
            return
        me = guild.me
        if not me.guild_permissions.administrator:
            await interaction.response.send_message(
                f"{e('warn')} I need the **Administrator** permission for the setup (roles, channels, AutoMod). "
                "Give my role Administrator, run `/setup`, and you can remove it again afterwards except for "
                "Manage Roles, Manage Channels, Manage Messages, Moderate Members and Mention Everyone.",
                ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        report: list[str] = []
        warnings: list[str] = []
        try:
            roles = await self._roles(guild, report, warnings)
            channels = await self._channels(guild, roles, report, warnings)
            await self._settings(guild, channels, community, report, warnings)
            if automod:
                await self._automod(guild, roles, channels, report, warnings)
            if panels:
                await self._panels(guild, channels, report, warnings)
        except discord.HTTPException as ex:
            log.exception("setup failed")
            warnings.append(f"Stopped: {ex}")
        em = discord.Embed(colour=YELLOW if warnings else GREEN,
                           title=f"{e('logo')}  Setup {'finished with warnings' if warnings else 'complete'}",
                           description="\n".join(report)[:3500] or "Nothing to do.")
        if warnings:
            em.add_field(name=f"{e('warn')} Warnings", value="\n".join(f"• {w}" for w in warnings)[:1024], inline=False)
        em.add_field(name="Next steps", value="• Drag my role **above** the roles I manage (Server Settings → Roles)\n"
                                              "• Give yourself **Maintainer**, your team **Moderator**\n"
                                              "• Check #verify and #roles", inline=False)
        await interaction.followup.send(embed=em, ephemeral=True)
        await self.bot.log_to(guild, "modlog", embeds.log_embed(f"{e('logo')} Setup run",
                                                                 f"by {interaction.user.mention}\n" + "\n".join(report)))

    # ------------------------------------------------------------------------------------ roles
    async def _roles(self, guild: discord.Guild, report: list[str], warnings: list[str]) -> dict[str, discord.Role]:
        out: dict[str, discord.Role] = {}
        created = 0
        for spec in layout.ROLES:
            role = self.bot.role(guild, spec.key) or discord.utils.get(guild.roles, name=spec.name)
            perms = discord.Permissions(**{p: True for p in spec.permissions})
            if role is None:
                role = await guild.create_role(name=spec.name, colour=spec.color, hoist=spec.hoist,
                                               mentionable=spec.mentionable, permissions=perms,
                                               reason="AntiRat setup")
                created += 1
            elif role < guild.me.top_role and not role.managed:
                await role.edit(colour=spec.color, hoist=spec.hoist, permissions=perms, reason="AntiRat setup")
            else:
                warnings.append(f"Role **{role.name}** is above my role - left unchanged")
            out[spec.key] = role
            self.bot.store.set("guilds", str(guild.id), "roles", spec.key, value=role.id)
        # order: Maintainer > Moderator > Rat Hunter > Member > pings (all below the bot's own role)
        try:
            top = guild.me.top_role.position
            wanted = [out[s.key] for s in layout.ROLES if out[s.key] < guild.me.top_role]
            positions = {r: max(1, top - 1 - i) for i, r in enumerate(wanted)}
            await guild.edit_role_positions(positions, reason="AntiRat setup")
        except discord.HTTPException as ex:
            warnings.append(f"Could not sort roles: {ex.text}")
        report.append(f"{e('safe')} Roles: {created} created, {len(out) - created} updated")
        return out

    # --------------------------------------------------------------------------------- channels
    def _overwrites(self, guild: discord.Guild, roles: dict[str, discord.Role], preset: str
                    ) -> dict[discord.abc.Snowflake, discord.PermissionOverwrite]:
        ow: dict[discord.abc.Snowflake, discord.PermissionOverwrite] = {}
        for who, perms in layout.PRESETS[preset].items():
            target = guild.default_role if who == "everyone" else roles.get(who)
            if target is not None:
                ow[target] = discord.PermissionOverwrite(**perms)
        for key in ("moderator", "maintainer"):
            if key in roles:
                ow[roles[key]] = discord.PermissionOverwrite(**layout.STAFF_EXTRA)
        ow[guild.me] = discord.PermissionOverwrite(**layout.BOT_PERMS)
        return ow

    async def _channels(self, guild: discord.Guild, roles: dict[str, discord.Role], report: list[str],
                        warnings: list[str]) -> dict[str, discord.abc.GuildChannel]:
        out: dict[str, discord.abc.GuildChannel] = {}
        created = updated = 0
        community = "COMMUNITY" in guild.features
        for cpos, cat_spec in enumerate(layout.CATEGORIES):
            cat_preset = "staff" if cat_spec.staff_only else ("public_ro" if cat_spec.key == "start" else "member_ro")
            cat_ow = self._overwrites(guild, roles, cat_preset)
            cid = self.bot.store.get("guilds", str(guild.id), "categories", cat_spec.key)
            category = guild.get_channel(cid) if cid else None
            if not isinstance(category, discord.CategoryChannel):
                category = discord.utils.get(guild.categories, name=cat_spec.name)
            if category is None:
                category = await guild.create_category(cat_spec.name, overwrites=cat_ow, reason="AntiRat setup")
                created += 1
            else:
                await category.edit(overwrites=cat_ow, reason="AntiRat setup")
            self.bot.store.set("guilds", str(guild.id), "categories", cat_spec.key, value=category.id)

            for spec in cat_spec.channels:
                ow = self._overwrites(guild, roles, spec.preset)
                ch = self.bot.channel(guild, spec.key)
                if ch is None:
                    ch = discord.utils.get(category.channels, name=spec.name)
                if ch is None:
                    ch = await self._create(guild, category, spec, ow, community, warnings)
                    created += 1
                else:
                    await self._update(ch, category, spec, ow, community)
                    updated += 1
                out[spec.key] = ch
                self.bot.store.set("guilds", str(guild.id), "channels", spec.key, value=ch.id)
        report.append(f"{e('safe')} Channels: {created} created, {updated} updated")
        return out

    async def _create(self, guild: discord.Guild, category: discord.CategoryChannel, spec: layout.ChannelSpec,
                      ow, community: bool, warnings: list[str]) -> discord.abc.GuildChannel:
        if spec.kind == "forum":
            try:
                return await guild.create_forum(spec.name, category=category, topic=spec.topic, overwrites=ow,
                                                available_tags=self._tags(spec), slowmode_delay=spec.slowmode,
                                                default_layout=discord.ForumLayoutType.list_view,
                                                default_sort_order=discord.ForumOrderType.creation_date,
                                                reason="AntiRat setup")
            except discord.HTTPException as ex:
                warnings.append(f"Forum **{spec.name}** not possible ({ex.text}) - created a text channel instead")
        news = spec.kind == "news" and community
        return await guild.create_text_channel(spec.name, category=category, topic=spec.topic, overwrites=ow,
                                               slowmode_delay=spec.slowmode, news=news, reason="AntiRat setup")

    async def _update(self, ch: discord.abc.GuildChannel, category: discord.CategoryChannel,
                      spec: layout.ChannelSpec, ow, community: bool) -> None:
        kwargs = dict(overwrites=ow, category=category, reason="AntiRat setup")
        if isinstance(ch, discord.ForumChannel):
            have = {t.name for t in ch.available_tags}
            tags = list(ch.available_tags) + [t for t in self._tags(spec) if t.name not in have]
            await ch.edit(topic=spec.topic, available_tags=tags[:20], slowmode_delay=spec.slowmode, **kwargs)
        elif isinstance(ch, discord.TextChannel):
            extra = {}
            if spec.kind == "news" and community and not ch.is_news():
                extra["type"] = discord.ChannelType.news
            await ch.edit(topic=spec.topic, slowmode_delay=spec.slowmode, **extra, **kwargs)
        else:
            await ch.edit(**kwargs)

    @staticmethod
    def _tags(spec: layout.ChannelSpec) -> list[discord.ForumTag]:
        # Forum tags only accept unicode or server emojis, so the unicode fallback is used here.
        return [discord.ForumTag(name=t.name, emoji=FALLBACK.get(t.emoji, t.emoji), moderated=t.moderated)
                for t in spec.tags]

    # --------------------------------------------------------------------------------- settings
    async def _settings(self, guild: discord.Guild, ch: dict[str, discord.abc.GuildChannel], community: bool,
                        report: list[str], warnings: list[str]) -> None:
        flags = discord.SystemChannelFlags()
        flags.join_notifications = False      # the bot welcomes members itself after verification
        flags.premium_subscriptions = True
        flags.guild_reminder_notifications = False
        kwargs = dict(verification_level=discord.VerificationLevel.medium,
                      explicit_content_filter=discord.ContentFilter.all_members,
                      default_notifications=discord.NotificationLevel.only_mentions,
                      system_channel=ch.get("general"), system_channel_flags=flags, reason="AntiRat setup")
        try:
            await guild.edit(**kwargs)
            report.append(f"{e('safe')} Settings: verification *medium*, media filter *all members*, "
                          f"notifications *mentions only*")
        except discord.HTTPException as ex:
            warnings.append(f"Server settings: {ex.text}")
        try:
            # The server widget feeds the live member badge in the GitHub README (shields.io).
            await guild.edit_widget(enabled=True, reason="AntiRat setup")
            report.append(f"{e('safe')} Server widget enabled (live Discord badge in the README)")
        except discord.HTTPException as ex:
            warnings.append(f"Server widget: {ex.text}")
        if community:
            try:
                await guild.edit(community=True, rules_channel=ch.get("rules"), public_updates_channel=ch.get("modlog"),
                                 description=layout.SERVER_DESCRIPTION, reason="AntiRat setup")
                for key in ("announcements", "rule_updates", "verified"):
                    c = ch.get(key)
                    if isinstance(c, discord.TextChannel) and not c.is_news():
                        await c.edit(type=discord.ChannelType.news)
                report.append(f"{e('safe')} Community enabled (rules screen, announcement channels)")
            except discord.HTTPException as ex:
                warnings.append(f"Community: {ex.text}")

    # ---------------------------------------------------------------------------------- automod
    async def _automod(self, guild: discord.Guild, roles: dict[str, discord.Role],
                       ch: dict[str, discord.abc.GuildChannel], report: list[str], warnings: list[str]) -> None:
        try:
            existing = {r.name for r in await guild.fetch_automod_rules()}
        except discord.HTTPException as ex:
            warnings.append(f"AutoMod: {ex.text}")
            return
        exempt = [roles[k] for k in ("maintainer", "moderator") if k in roles]
        alert = ch.get("modlog")
        made = 0
        for spec in layout.AUTOMOD:
            if spec.name in existing:
                continue
            actions = [discord.AutoModRuleAction(type=discord.AutoModRuleActionType.block_message,
                                                 custom_message=spec.message or None)]
            if alert is not None and spec.kind != "spam":
                actions.append(discord.AutoModRuleAction(type=discord.AutoModRuleActionType.send_alert_message,
                                                         channel_id=alert.id))
            if spec.kind == "keyword":
                trigger = discord.AutoModTrigger(type=discord.AutoModRuleTriggerType.keyword,
                                                 keyword_filter=list(spec.keywords) or None,
                                                 regex_patterns=list(spec.regex) or None)
            elif spec.kind == "mention_spam":
                trigger = discord.AutoModTrigger(type=discord.AutoModRuleTriggerType.mention_spam,
                                                 mention_limit=spec.mention_limit, mention_raid_protection=True)
                if spec.timeout_minutes:
                    from datetime import timedelta
                    actions.append(discord.AutoModRuleAction(type=discord.AutoModRuleActionType.timeout,
                                                             duration=timedelta(minutes=spec.timeout_minutes)))
            else:
                trigger = discord.AutoModTrigger(type=discord.AutoModRuleTriggerType.spam)
            try:
                await guild.create_automod_rule(name=spec.name, event_type=discord.AutoModRuleEventType.message_send,
                                                trigger=trigger, actions=actions, enabled=True, exempt_roles=exempt,
                                                reason="AntiRat setup")
                made += 1
            except discord.HTTPException as ex:
                warnings.append(f"AutoMod rule '{spec.name}': {ex.text}")
        report.append(f"{e('safe')} AutoMod: {made} rule(s) created, {len(existing)} already existed")

    # ----------------------------------------------------------------------------------- panels
    async def _panels(self, guild: discord.Guild, ch: dict[str, discord.abc.GuildChannel], report: list[str],
                      warnings: list[str]) -> None:
        mentions = {k: c.mention for k, c in ch.items()}
        repo = self.bot.cfg.github_repo
        links = link_view(("GitHub", f"https://github.com/{repo}", "logo"),
                          ("Download", f"https://github.com/{repo}/releases/latest", "update"))
        lang = i18n.lang_of(self.bot, guild)
        for item in panel_buttons.buttons_view(lang, ("scan", "report", "hacked")).children:
            links.add_item(item)
        panels = [
            ("welcome", "welcome", embeds.welcome_embed(guild, mentions), links, False),
            ("rules", "rules", embeds.rules_embed(), None, False),
            ("verify", "verify", embeds.verify_embed(), VerifyView(), False),
            ("roles", "roles", embeds.roles_embed(), RolesView(), False),
            ("faq", "faq", embeds.faq_embed(), None, False),
            ("scan", "scan", embeds.scan_info_embed(self.bot.cfg.sandbox_enabled, self.bot.cfg.max_jar_mb),
             panel_buttons.buttons_view(lang, ("scan", "how")), True),
            ("ratted", "ratted", embeds.hacked_embed(self.bot.user), HelpTicketView(), True),
            ("staff", "staff", embeds.staff_info_embed(), None, True),
            ("verified", "verified", embeds.reviews_info_embed(repo), link_view(
                ("Request on GitHub", f"https://github.com/{repo}/issues/new?template=verify-request.md", "star")), True),
        ]
        done = 0
        for key, chan_key, embed, view, pin in panels:
            channel = ch.get(chan_key)
            if not isinstance(channel, discord.TextChannel):
                continue
            mid = self.bot.store.get("guilds", str(guild.id), "panels", key)
            msg = None
            if mid:
                try:
                    msg = await channel.fetch_message(mid)
                    await msg.edit(embed=embed, view=view)
                except discord.NotFound:
                    msg = None
            if msg is None:
                msg = await channel.send(embed=embed, view=view or discord.utils.MISSING)
                self.bot.store.set("guilds", str(guild.id), "panels", key, value=msg.id)
                if pin:
                    try:
                        await msg.pin(reason="AntiRat setup")
                    except discord.HTTPException as ex:
                        warnings.append(f"Pin in {channel.mention}: {ex.text}")
            done += 1
        report.append(f"{e('safe')} Panels: {done} posted or refreshed")

    @app_commands.command(name="language", description="Language of scan and sandbox results in this server")
    @app_commands.describe(language="English or Deutsch")
    @app_commands.choices(language=[app_commands.Choice(name=v, value=k) for k, v in i18n.LANGS.items()])
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.guild_only()
    async def language_cmd(self, interaction: discord.Interaction, language: app_commands.Choice[str]) -> None:
        assert interaction.guild is not None
        self.bot.store.set("guilds", str(interaction.guild.id), "lang", value=language.value)
        text = ("Scan- und Sandbox-Ergebnisse kommen jetzt auf Deutsch." if language.value == "de"
                else "Scan and sandbox results are now in English.")
        await interaction.response.send_message(f"{e('safe')} {text}", ephemeral=True)


async def setup(bot: "AntiRatBot") -> None:
    await bot.add_cog(Setup(bot))
