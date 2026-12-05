"""The server design that /setup creates: roles, categories, channels, permissions, AutoMod and settings.

Everything is looked up by name first, so running /setup again only adds what is missing (and refreshes
topics, permissions and the info panels) instead of creating duplicates.
"""
from __future__ import annotations

from dataclasses import dataclass

# ---------------------------------------------------------------------------------------------- roles


@dataclass(frozen=True)
class RoleSpec:
    key: str
    name: str
    color: int
    hoist: bool = False
    mentionable: bool = False
    permissions: tuple[str, ...] = ()
    description: str = ""


ROLES: list[RoleSpec] = [
    RoleSpec("maintainer", "Maintainer", 0xD8302F, hoist=True, permissions=("administrator",),
             description="Develops AntiRat. Full access."),
    RoleSpec("moderator", "Moderator", 0xE67E22, hoist=True,
             permissions=("manage_messages", "manage_threads", "moderate_members", "kick_members", "view_audit_log",
                          "manage_nicknames", "mute_members", "move_members"),
             description="Keeps the server safe, reviews rat reports."),
    RoleSpec("rat_hunter", "Rat Hunter", 0x9664DC, hoist=True,
             description="Reported a rat that was confirmed and added to the blocklist."),
    RoleSpec("verified_dev", "Reviewed Developer", 0xF1C40F, hoist=True,
             description="Develops a mod that was reviewed by AntiRat (given by a reviewer)."),
    RoleSpec("member", "Member", 0x99AAB5,
             description="Verified member. Given by the button in #verify."),
    RoleSpec("release_pings", "Release Pings", 0x43B560,
             description="Pinged for new AntiRat versions (self-assign in #roles)."),
    RoleSpec("rule_pings", "Rule Update Pings", 0x408CE6,
             description="Pinged when new rats are added to the blocklist (self-assign in #roles)."),
]

# ------------------------------------------------------------------------------------------- channels

# Permission presets (who may see / write). "everyone" = @everyone, other names are role keys.
PRESETS: dict[str, dict[str, dict[str, bool]]] = {
    # Visible before verification, read-only.
    "public_ro": {
        "everyone": {"view_channel": True, "read_message_history": True, "send_messages": False,
                     "add_reactions": False, "create_public_threads": False, "create_private_threads": False},
    },
    # Only after verification, normal chat.
    "member_rw": {
        "everyone": {"view_channel": False},
        "member": {"view_channel": True, "send_messages": True, "read_message_history": True,
                   "attach_files": False, "embed_links": True, "add_reactions": True,
                   "create_public_threads": True, "send_messages_in_threads": True},
    },
    # Only after verification, read-only (announcements, info).
    "member_ro": {
        "everyone": {"view_channel": False},
        "member": {"view_channel": True, "read_message_history": True, "send_messages": False,
                   "add_reactions": True, "create_public_threads": False},
    },
    # The only channel where files may be posted - every jar is scanned by the bot.
    "scan": {
        "everyone": {"view_channel": False},
        "member": {"view_channel": True, "send_messages": True, "attach_files": True,
                   "read_message_history": True, "use_application_commands": True,
                   "create_public_threads": False, "embed_links": False},
    },
    # Forum where only the bot creates posts (/report); members can discuss inside.
    "reports": {
        "everyone": {"view_channel": False},
        "member": {"view_channel": True, "read_message_history": True, "send_messages": False,
                   "send_messages_in_threads": True, "create_public_threads": False, "attach_files": False},
    },
    # Normal forum (suggestions).
    "forum_rw": {
        "everyone": {"view_channel": False},
        "member": {"view_channel": True, "read_message_history": True, "send_messages": True,
                   "send_messages_in_threads": True, "attach_files": False},
    },
    # Staff only.
    "staff": {
        "everyone": {"view_channel": False},
        "moderator": {"view_channel": True, "send_messages": True, "read_message_history": True,
                      "attach_files": True},
    },
}
# Moderators can always moderate member channels.
STAFF_EXTRA = {"view_channel": True, "send_messages": True, "manage_messages": True, "manage_threads": True,
               "read_message_history": True}
# What the bot itself needs in every channel it manages.
BOT_PERMS = {"view_channel": True, "send_messages": True, "send_messages_in_threads": True, "embed_links": True,
             "attach_files": True, "read_message_history": True, "manage_messages": True, "manage_threads": True,
             "create_public_threads": True, "create_private_threads": True, "use_external_emojis": True,
             "mention_everyone": True}


@dataclass(frozen=True)
class ForumTagSpec:
    name: str
    emoji: str  # theme emoji key or unicode
    moderated: bool = False


@dataclass(frozen=True)
class ChannelSpec:
    key: str
    name: str
    kind: str  # text | news | forum
    preset: str
    topic: str
    slowmode: int = 0
    tags: tuple[ForumTagSpec, ...] = ()


@dataclass(frozen=True)
class CategorySpec:
    key: str
    name: str
    channels: tuple[ChannelSpec, ...]
    staff_only: bool = False


REPORT_TAGS = (
    ForumTagSpec("Pending review", "ar_queue", moderated=True),
    ForumTagSpec("Confirmed rat", "ar_danger", moderated=True),
    ForumTagSpec("Clean / false alarm", "ar_safe", moderated=True),
    ForumTagSpec("Needs info", "ar_warn", moderated=True),
)
REVIEW_TAGS = (
    ForumTagSpec("Pending review", "ar_queue", moderated=True),
    ForumTagSpec("Reviewed", "ar_reviewed", moderated=True),
    ForumTagSpec("Rejected", "ar_danger", moderated=True),
    ForumTagSpec("Needs info", "ar_warn", moderated=True),
)
ARCHIVE_TAGS = (
    ForumTagSpec("Known rat", "ar_danger"),
    ForumTagSpec("Suspicious", "ar_warn"),
    ForumTagSpec("Sandbox: malicious", "ar_sandbox"),
    ForumTagSpec("Sandbox: suspicious", "ar_eye"),
    ForumTagSpec("Sandbox: nothing", "ar_safe"),
    ForumTagSpec("Inconclusive", "ar_queue"),
)
SUGGESTION_TAGS = (
    ForumTagSpec("Mod", "ar_logo"),
    ForumTagSpec("Scanner", "ar_scan"),
    ForumTagSpec("Bot", "🤖"),
    ForumTagSpec("Planned", "ar_update", moderated=True),
    ForumTagSpec("Done", "ar_safe", moderated=True),
)

CATEGORIES: list[CategorySpec] = [
    CategorySpec("start", "📌 START HERE", (
        ChannelSpec("welcome", "👋・welcome", "text", "public_ro",
                    "Welcome to AntiRat - protection against rat mods that steal Minecraft & Discord accounts."),
        ChannelSpec("rules", "📜・rules", "text", "public_ro",
                    "Server rules. By verifying you agree to them."),
        ChannelSpec("verify", "✅・verify", "text", "public_ro",
                    "Press the button to unlock the server."),
    )),
    CategorySpec("antirat", "🛡️ ANTIRAT", (
        ChannelSpec("announcements", "📢・announcements", "news", "member_ro",
                    "New AntiRat releases and important news. Get pinged: #roles."),
        ChannelSpec("rule_updates", "🧬・rule-updates", "news", "member_ro",
                    "New rats on the blocklist and rule updates (signed, delivered to every AntiRat install)."),
        ChannelSpec("verified", "⭐・reviewed-mods", "news", "member_ro",
                    "Mod files reviewed by the AntiRat team. Exact files only - every version is checked on its own."),
        ChannelSpec("faq", "❓・faq", "text", "member_ro",
                    "Frequently asked questions about AntiRat and rats."),
        ChannelSpec("roles", "🎭・roles", "text", "member_ro",
                    "Choose which pings you want."),
    )),
    CategorySpec("help", "🔍 SCAN & HELP", (
        ChannelSpec("scan", "🔍・scan-a-mod", "text", "scan",
                    "Drop a .jar here (or use /scan) - the bot checks it for rats. Never run mods from unknown sources!",
                    slowmode=15),
        ChannelSpec("ratted", "🛟・i-got-ratted", "text", "member_rw",
                    "Think you ran a rat? Read the pinned guide first, then ask here. Never post tokens or passwords!",
                    slowmode=10),
        ChannelSpec("support", "💬・support", "text", "member_rw",
                    "Questions about installing or using AntiRat.", slowmode=5),
        ChannelSpec("reports", "🚩・rat-reports", "forum", "reports",
                    "Rat reports created with /report. Moderators review every post; confirmed rats go on the blocklist.",
                    tags=REPORT_TAGS),
        ChannelSpec("reviews", "🌟・review-requests", "forum", "reports",
                    "Review requests created with /verify-request. The bot scans each file (static, sandbox, "
                    "VirusTotal), a reviewer decides. Reviewed files get a ★ in AntiRat.", tags=REVIEW_TAGS),
        ChannelSpec("archive", "🗂️・scan-archive", "forum", "reports",
                    "Every suspicious scan and every sandbox report - one post per file. Search by mod name or "
                    "SHA-256 before you download something.", tags=ARCHIVE_TAGS),
    )),
    CategorySpec("community", "💬 COMMUNITY", (
        ChannelSpec("general", "💬・general", "text", "member_rw", "Chat about anything AntiRat and Minecraft."),
        ChannelSpec("suggestions", "💡・suggestions", "forum", "forum_rw",
                    "Ideas for the mod, the scanner or this bot. One idea per post.", tags=SUGGESTION_TAGS),
        ChannelSpec("bugs", "🐛・bug-reports", "text", "member_rw",
                    "Found a bug or a false alarm? Include the AntiRat version and logs/antirat.log.", slowmode=10),
        ChannelSpec("offtopic", "🎲・off-topic", "text", "member_rw", "Everything else."),
    )),
    CategorySpec("staff", "🔒 STAFF", (
        ChannelSpec("staff", "🛠️・staff-chat", "text", "staff", "Staff discussion."),
        ChannelSpec("modlog", "📋・mod-log", "text", "staff",
                    "Bot log: removed rats, leaked tokens, report reviews, setup changes."),
        ChannelSpec("sandbox_log", "📦・sandbox-log", "text", "staff",
                    "Full sandbox reports (network capture, file access, processes)."),
    ), staff_only=True),
]

# ------------------------------------------------------------------------------------------ AutoMod

PHISHING_KEYWORDS = [
    "*free nitro*", "*nitro for free*", "*steam gift*", "*gift from steam*", "*discord-nitro*", "*dlscord*",
    "*discorcl*", "*steamcommunlty*", "*@everyone free*", "*claim your nitro*", "*airdrop*",
]


@dataclass(frozen=True)
class AutoModSpec:
    name: str
    kind: str  # keyword | spam | mention_spam | keyword_preset
    keywords: tuple[str, ...] = ()
    regex: tuple[str, ...] = ()
    mention_limit: int = 0
    message: str = ""
    timeout_minutes: int = 0


AUTOMOD: list[AutoModSpec] = [
    AutoModSpec("AntiRat: phishing & scam phrases", "keyword", tuple(PHISHING_KEYWORDS),
                message="Blocked: this looks like a scam/phishing message."),
    AutoModSpec("AntiRat: leaked tokens & webhooks", "keyword", regex=(
        r"[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}",          # Discord token
        r"discord(app)?\.com/api/webhooks/\d+/[\w-]{20,}",                        # webhook URL
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}",      # JWT (Minecraft session token)
    ), message="Blocked: never post tokens or webhook URLs - they give full access to your account."),
    AutoModSpec("AntiRat: mention spam", "mention_spam", mention_limit=6, timeout_minutes=10,
                message="Too many mentions."),
    AutoModSpec("AntiRat: spam", "spam"),
]

# ----------------------------------------------------------------------------------- server settings

SERVER_DESCRIPTION = ("Official AntiRat community - protection against rat mods that steal Minecraft and Discord "
                      "accounts. Scan mods, report rats, get help if you were ratted.")

RULES = [
    ("Be respectful", "No harassment, hate speech, or personal attacks. Disagree politely."),
    ("No malware - ever", "Do not share rats, stealers, cracked clients or \"free\" cheats. Only post suspicious "
                          "jars in #scan-a-mod so the bot can check them. Sharing malware = instant ban."),
    ("Never share secrets", "Never post passwords, session tokens, Discord tokens, webhook URLs or account details - "
                            "not even to staff. Staff will never ask for them."),
    ("Report, don't spread", "Found a rat? Use /report. Don't repost download links of malware."),
    ("No advertising", "No unsolicited ads, invites or DM advertising."),
    ("English please", "Keep public channels in English so moderators can help."),
    ("Follow Discord's rules", "Discord Terms of Service and Community Guidelines apply."),
]

FAQ = [
    ("What is a rat?", "A *remote access trojan* - here: a mod that secretly steals your Minecraft session token, "
                       "Discord token, browser passwords or crypto wallets and sends them to the attacker."),
    ("How does AntiRat protect me?", "It scans every mod at startup, hides your real session token from mods "
                                     "(they get a decoy), blocks webhooks/Telegram bots/paste sites and alerts you "
                                     "in-game. The real token is only used for Mojang's own login. The hardened mode "
                                     "also stops raw sockets, reading Discord/browser files, PowerShell and "
                                     "command-line tricks."),
    ("Where do I download AntiRat?", "Only from the official GitHub releases. Every release has a SHA-256 file and a "
                                     "build attestation - re-uploads elsewhere can be fake copies."),
    ("Is a clean scan a guarantee?", "No. A scan is an automatic assessment. Brand-new rats can be missed - only "
                                     "use mods from trusted sources (Modrinth, CurseForge, the developer's GitHub)."),
    ("What does the sandbox do?", "Suspicious jars are started in an isolated, offline Minecraft instance with a "
                                  "decoy session token and fake account files. The bot reports what the mod tried "
                                  "to read, run or send. The mod never reaches the internet."),
    ("What does ★ Reviewed by AntiRat mean?", "The team checked **this exact file** (static scan, sandbox, "
                                              "VirusTotal, manual look) and found nothing malicious. AntiRat then "
                                              "shows a ★ and stops false alarms. Another version or a re-upload has "
                                              "a different hash and is NOT reviewed. Not a guarantee."),
    ("How do I get my mod reviewed?", "Use /verify-request with the jar and its official download page, or the "
                                      "\"Request review\" button in AntiRat. Developers with several releases can "
                                      "become trusted developers - new Modrinth files are then checked automatically."),
    ("I got ratted - what now?", "Follow the guide in #i-got-ratted or use /hacked."),
]
