"""German for the messages members see most (scan and sandbox results). Per server: /language (staff).

The embeds are built in English (embeds.py); localize() replaces known phrases afterwards. Phrases are matched as
whole substrings, longest first, so a missing entry simply stays English instead of breaking the message.
Findings that the scanner/sandbox generate (single detections) stay English - they are technical names.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import discord

if TYPE_CHECKING:
    from .bot import AntiRatBot

LANGS = {"en": "English", "de": "Deutsch"}

DE: dict[str, str] = {
    # scan result
    "Known rat": "Bekannter Rat",
    "This exact file is on the AntiRat blocklist. **Delete it** and do not run it.":
        "Genau diese Datei steht auf der AntiRat-Blockliste. **Lösche sie** und starte sie nicht.",
    "Suspicious": "Verdächtig",
    "This mod contains several indicators typical for rats. Only use it if it comes from a source you fully trust.":
        "Diese Mod enthält mehrere typische Rat-Merkmale. Nutze sie nur, wenn sie aus einer Quelle stammt, der du voll vertraust.",
    "No rat detected": "Kein Rat erkannt",
    "A few harmless indicators, below the alarm threshold.": "Ein paar harmlose Merkmale, unter der Alarmschwelle.",
    "Clean": "Sauber",
    "No rat indicators found.": "Keine Rat-Merkmale gefunden.",
    "Reviewed by AntiRat": "Von AntiRat geprüft",
    "Risk score": "Risikowert",
    "threshold": "Schwelle",
    "Published on Modrinth": "Auf Modrinth veröffentlicht",
    "Not on Modrinth": "Nicht auf Modrinth",
    "Modrinth not checked": "Modrinth nicht geprüft",
    "Blocklist": "Blockliste",
    "Not listed": "Nicht gelistet",
    "Listed": "Gelistet",
    "Webhook targets": "Webhook-Ziele",
    "None": "Keine",
    "Unknown file": "Unbekannte Datei",
    "never uploaded to VirusTotal": "nie bei VirusTotal hochgeladen",
    "engines": "Engines",
    "Findings": "Funde",
    " - ignored, reviewed file": " - ignoriert, geprüfte Datei",
    "Could not read the whole jar: ": "Konnte nicht die ganze Jar lesen: ",
    "Note": "Hinweis",
    "checked for": "geprüft für",
    "Automatic assessment - no guarantee": "Automatische Einschätzung - keine Garantie",
    "Scanning…": "Wird gescannt…",
    "Scan failed": "Scan fehlgeschlagen",
    "Dangerous file removed": "Gefährliche Datei entfernt",
    "more in the report": "weitere im Bericht",
    # sandbox result
    "Malicious behaviour observed": "Schädliches Verhalten beobachtet",
    "Suspicious behaviour observed": "Verdächtiges Verhalten beobachtet",
    "Nothing malicious observed": "Nichts Schädliches beobachtet",
    "Inconclusive - the mod did not run": "Kein Ergebnis - die Mod lief nicht",
    "Session token (decoy)": "Session-Token (Köder)",
    "Stolen and sent": "Gestohlen und gesendet",
    "Not touched": "Nicht angefasst",
    "not sent anywhere": "nirgendwohin gesendet",
    "Read by the mod": "Von der Mod gelesen",
    "Data sent out": "Gesendete Daten",
    "Contacted": "Kontaktiert",
    "Sensitive files read": "Gelesene sensible Dateien",
    "Looked for": "Gesucht nach",
    "Programs started": "Gestartete Programme",
    "Persistence / dropped files": "Autostart / abgelegte Dateien",
    "Timeline": "Ablauf",
    "Extra checks": "Zusatzprüfungen",
    "Game": "Spiel",
    "Started normally and joined a world after": "Normal gestartet und Welt betreten nach",
    "Started normally": "Normal gestartet",
    "observed": "beobachtet",
    "in-game": "im Spiel",
    "Did not start": "Nicht gestartet",
    "Isolated sandbox · no internet": "Isolierte Sandbox · kein Internet",
    "cached result": "gespeichertes Ergebnis",
    "Same file analysed": "Gleiche Datei analysiert am",
    "Identical to the official file of": "Identisch mit der offiziellen Datei von",
    "Differs from official": "Weicht vom Original ab",
    "Same classes as the official": "Gleiche Klassen wie das offizielle",
    "Shares": "Teilt",
    "of its code with": "seines Codes mit",
    "Decrypted": "Entschlüsselte",
    "hidden address(es) at runtime": "versteckte Adresse(n) zur Laufzeit",
    "Second run": "Zweiter Lauf",
    "First run": "Erster Lauf",
    "Restarted once after a sandbox problem": "Nach einem Sandbox-Problem einmal neu gestartet",
    "Stopped early - the verdict was already clear": "Früh beendet - das Ergebnis war schon klar",
    "Sandbox queued": "Sandbox in der Warteschlange",
    "starting now": "startet jetzt",
    "in the queue": "in der Warteschlange",
    "position": "Position",
    "Sandbox failed": "Sandbox fehlgeschlagen",
    "Sandbox run cancelled": "Sandbox-Lauf abgebrochen",
}
_ORDERED = sorted(DE.items(), key=lambda kv: -len(kv[0]))


def lang_of(bot: "AntiRatBot", guild: discord.abc.Snowflake | None) -> str:
    if guild is None:
        return "en"
    return str(bot.store.get("guilds", str(guild.id), "lang", default="en") or "en")


def tr(text: str | None, lang: str) -> str | None:
    if not text or lang != "de":
        return text
    for en, de in _ORDERED:
        if en in text:
            text = text.replace(en, de)
    return text


def localize(em: discord.Embed, lang: str) -> discord.Embed:
    """Translates an embed in place (title, description, author, fields, footer) and returns it."""
    if lang != "de":
        return em
    em.title = tr(em.title, lang)
    em.description = tr(em.description, lang)
    if em.author and em.author.name:
        em.set_author(name=tr(em.author.name, lang) or "", url=em.author.url, icon_url=em.author.icon_url)
    fields = [(tr(f.name, lang), tr(f.value, lang), f.inline) for f in em.fields]
    em.clear_fields()
    for name, value, inline in fields:
        em.add_field(name=(name or "")[:256], value=(value or "")[:1024], inline=inline)
    if em.footer and em.footer.text:
        em.set_footer(text=(tr(em.footer.text, lang) or "")[:2048], icon_url=em.footer.icon_url)
    return em
