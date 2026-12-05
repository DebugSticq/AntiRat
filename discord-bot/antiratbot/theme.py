"""Colours, custom emojis and small formatting helpers shared by all embeds."""
from __future__ import annotations

import discord

# Embed colours
GREEN = 0x43B560
YELLOW = 0xF0BE28
RED = 0xD63031
BLUE = 0x408CE6
PURPLE = 0x9664DC
GREY = 0x2B2D31
BRAND = 0xD8302F

# Custom (application) emojis: name -> fallback used until they are uploaded.
FALLBACK = {
    "ar_logo": "🛡️",
    "ar_safe": "✅",
    "ar_warn": "⚠️",
    "ar_danger": "⛔",
    "ar_scan": "🔍",
    "ar_verified": "☑️",
    "ar_hash": "#️⃣",
    "ar_token": "🔑",
    "ar_webhook": "🪝",
    "ar_network": "🌐",
    "ar_file": "📄",
    "ar_process": "💻",
    "ar_sandbox": "📦",
    "ar_report": "🚩",
    "ar_update": "⬆️",
    "ar_queue": "⏳",
    "ar_help": "🛟",
    "ar_lock": "🔒",
    "ar_rat": "🐀",
    "ar_online": "🟢",
    "ar_offline": "🔴",
    "ar_link": "🔗",
    "ar_download": "📥",
    "ar_ticket": "🎫",
    "ar_chat": "💬",
    "ar_check": "✅",
    "ar_uncheck": "⬜",
    "ar_clock": "🕒",
    "ar_server": "🖥️",
    "ar_bell": "🔔",
    "ar_trophy": "🏆",
    "ar_eye": "👁️",
    "ar_radar": "📡",
    "ar_jar": "🫙",
    "ar_code": "🧩",
    "ar_star": "⭐",
    "ar_reviewed": "🌟",
    "ar_revoke": "➖",
    "ar_partner": "🤝",
    "ar_invite": "📨",
    "ar_bait": "🪝",
    "ar_game": "🎮",
    "ar_info": "ℹ️",
    "ar_chart": "📊",
    "ar_folder": "🗂️",
}
# bar segments (left / middle / right × green, yellow, red, blue, empty)
_SQUARE = {"g": "🟩", "y": "🟨", "r": "🟥", "b": "🟦", "e": "⬛"}
for _part in "lmr":
    for _k, _sq in _SQUARE.items():
        FALLBACK[f"ar_bar_{_part}_{_k}"] = _sq

_resolved: dict[str, str] = {}


def set_emojis(emojis: list[discord.Emoji]) -> None:
    for e in emojis:
        if e.name in FALLBACK:
            _resolved[e.name] = str(e)


def e(name: str) -> str:
    """Emoji markup for embeds and messages, e.g. e('safe') -> <:ar_safe:123...>."""
    key = name if name.startswith("ar_") else "ar_" + name
    return _resolved.get(key) or FALLBACK.get(key, "")


def partial(name: str) -> discord.PartialEmoji | str:
    """Emoji object for buttons and forum tags."""
    key = name if name.startswith("ar_") else "ar_" + name
    markup = _resolved.get(key)
    if markup:
        return discord.PartialEmoji.from_str(markup)
    return FALLBACK.get(key, "")


def bar(value: int, maximum: int, width: int = 12) -> str:
    """Score bar like ▰▰▰▰▱▱▱▱ (capped)."""
    filled = 0 if maximum <= 0 else max(0, min(width, round(width * value / maximum)))
    return "▰" * filled + "▱" * (width - filled)


def emoji_bar(value: float, maximum: float, colour: str = "g", width: int = 10) -> str:
    """Pixel bar from the custom segment emojis, e.g. emoji_bar(7, 10, "y"). colour: g | y | r | b."""
    filled = 0 if maximum <= 0 else max(0, min(width, round(width * value / maximum)))
    if 0 < value and filled == 0:
        filled = 1  # something is there - show it
    out = []
    for i in range(width):
        part = "l" if i == 0 else "r" if i == width - 1 else "m"
        out.append(e(f"bar_{part}_{colour if i < filled else 'e'}"))
    return "".join(out)


def clip(text: str, limit: int) -> str:
    text = text or ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def code(text: str) -> str:
    return "`" + (text or "").replace("`", "ˋ") + "`"


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def footer(embed: discord.Embed, text: str, icon: str | None = None) -> discord.Embed:
    embed.set_footer(text=text, icon_url=icon)
    return embed
