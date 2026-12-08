"""German for the messages members see most (scan and sandbox results). Per server: /language (staff).

The embeds are built in English (embeds.py); localize() replaces known phrases afterwards. Phrases are matched as
whole substrings, longest first, so a missing entry simply stays English instead of breaking the message.
Findings that the scanner/sandbox generate (single detections) stay English - they are technical names.
"""
from __future__ import annotations

import re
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
DE.update({
    # sentences (substring replacement is safe for these)
    "Queued automatically - the report follows below.": "Automatisch eingereiht - der Bericht folgt unten.",
    "The full report is no longer stored - scan the file again for a fresh one.":
        "Der volle Bericht ist nicht mehr gespeichert - scanne die Datei erneut.",
    "That message has no .jar file or download link to check.": "Diese Nachricht hat keine .jar-Datei und keinen Download-Link.",
    "Protection against rat mods that steal Minecraft and Discord accounts.":
        "Schutz vor Rat-Mods, die Minecraft- und Discord-Accounts stehlen.",
    "drop a .jar here, post a download link, or press the button.":
        "lege eine .jar hier ab, poste einen Download-Link oder drück den Button.",
    "found a malicious mod? Tell us, we put it on the blocklist.":
        "schädliche Mod gefunden? Sag uns Bescheid, wir setzen sie auf die Blockliste.",
    "what to do right now, step by step.": "was du jetzt sofort tun solltest, Schritt für Schritt.",
    "suspicious mods are started in an isolated, offline game with fake accounts.":
        "verdächtige Mods werden in einem isolierten Offline-Spiel mit Fake-Accounts gestartet.",
    "Only you will see the result.": "Nur du siehst das Ergebnis.",
    "Please choose a `.jar` file.": "Bitte wähle eine `.jar`-Datei.",
    "Isolated · no internet · decoy accounts": "Isoliert · kein Internet · Köder-Accounts",
    "joins a world, then": "betritt eine Welt, dann",
    "more under Details": "weitere unter Details",
    "Not on the blocklist": "Nicht auf der Blockliste",
    "Game screen in the sandbox": "Spielbildschirm in der Sandbox",
    "Upload a smaller file, or post a download link instead (`/scan-url`).":
        "Lade eine kleinere Datei hoch oder poste stattdessen einen Download-Link (`/scan-url`).",
    "Upload the file again - uploads are kept for 2 hours.": "Lade die Datei erneut hoch - Uploads werden 2 Stunden aufbewahrt.",
    "The scanner is starting or updating. Try again in a minute.": "Der Scanner startet oder aktualisiert sich. Versuch es in einer Minute nochmal.",
    "It took too long. Try again; big or heavily obfuscated mods can take longer.":
        "Das hat zu lange gedauert. Versuch es nochmal; große oder stark verschleierte Mods brauchen länger.",
    "The link did not lead to a file. Copy the direct download link (right-click the download button).":
        "Der Link führte zu keiner Datei. Kopiere den direkten Download-Link (Rechtsklick auf den Download-Button).",
    "This is not a valid .jar - the file is damaged or not a mod.": "Das ist keine gültige .jar - die Datei ist kaputt oder keine Mod.",
    "The sandbox is offline right now. The team gets an alarm; please try again later.":
        "Die Sandbox ist gerade offline. Das Team wird alarmiert; versuch es später nochmal.",
    "Try again. If it keeps happening, tell the server staff (or use /report).":
        "Versuch es nochmal. Wenn es weiter passiert, sag dem Server-Team Bescheid (oder nutze /report).",
})

# Short labels: only replaced when the whole string matches (word() / results._t), never inside other text.
EXACT: dict[str, str] = {
    "Check a mod": "Mod prüfen", "How does it work?": "Wie funktioniert das?", "Report a rat": "Rat melden",
    "I got ratted": "Ich wurde geratted", "Mod file (.jar)": "Mod-Datei (.jar)", "Sandbox": "Sandbox",
    "Details": "Details", "Run in sandbox": "In der Sandbox starten", "Report": "Melden",
    "Public result page": "Öffentliche Ergebnisseite", "Source": "Quelle", "pts": "Pkt.", "threshold": "Schwelle",
    "Low risk": "Geringes Risiko", "Reviewed": "Geprüft", "Clean": "Sauber", "Suspicious": "Verdächtig",
    "Known rat": "Bekannter Rat", "Malicious": "Schädlich", "Nothing found": "Nichts gefunden",
    "Inconclusive": "Kein Ergebnis", "Queued": "Warteschlange", "Starting the game": "Spiel startet",
    "In the world": "In der Welt", "Analysing": "Auswertung", "position": "Position", "in-game": "im Spiel",
    "did not start": "nicht gestartet", "token stolen": "Token gestohlen", "token read": "Token gelesen",
    "official file": "Originaldatei", "data sent": "gesendet", "hosts": "Hosts", "files read": "Dateien",
    "programs": "Programme", "on Modrinth": "auf Modrinth", "not on Modrinth": "nicht auf Modrinth",
    "blocklisted": "Blockliste", "Findings": "Funde", "Listed": "Gelistet", "Scan failed": "Scan fehlgeschlagen",
    "Sandbox failed": "Sandbox fehlgeschlagen", "checked for": "geprüft für", "ready in": "fertig in",
    "Running in the isolated sandbox": "Läuft in der isolierten Sandbox",
    "Sandbox running": "Sandbox läuft",
    "Game screen hidden - click to show it (drawn by the mod)":
        "Spielbildschirm verdeckt - zum Anzeigen anklicken (von der Mod gezeichnet)",
}
_RX = re.compile("|".join(re.escape(k) for k in sorted(DE, key=len, reverse=True)))


def word(text: str, lang: str) -> str:
    """Exact-match translation of a short label (falls back to tr())."""
    if lang == "de" and text in EXACT:
        return EXACT[text]
    return tr(text, lang) or ""


def lang_of(bot: "AntiRatBot", guild: discord.abc.Snowflake | None) -> str:
    if guild is None:
        return "en"
    return str(bot.store.get("guilds", str(guild.id), "lang", default="en") or "en")


def tr(text: str | None, lang: str) -> str | None:
    if not text or lang != "de":
        return text
    # one pass, longest phrase first - replaced text is never translated a second time
    return _RX.sub(lambda m: DE[m.group(0)], text)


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
