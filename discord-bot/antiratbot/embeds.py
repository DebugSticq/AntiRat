"""All embeds of the bot in one place, so they share one look."""
from __future__ import annotations

import os
import re
import time

from collections import OrderedDict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import discord

from . import layout
from .antirat import Finding, ScanResult, mask_webhook
from .theme import (BLUE, BRAND, GREEN, GREY, PURPLE, RED, YELLOW, bar, clip, code, e, plural)

if TYPE_CHECKING:
    from .sandbox import SandboxReport

DISCLAIMER = "Automatic assessment - no guarantee"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _footer(embed: discord.Embed, bot_user: discord.abc.User | None, text: str) -> discord.Embed:
    embed.set_footer(text=text, icon_url=bot_user.display_avatar.url if bot_user else None)
    embed.timestamp = _now()
    return embed


# ------------------------------------------------------------------------------------------- scan

VERDICT = {
    "rat": (RED, "danger", "Known rat", "This exact file is on the AntiRat blocklist. **Delete it** and do not run it."),
    "suspicious": (YELLOW, "warn", "Suspicious",
                   "This mod contains several indicators typical for rats. Only use it if it comes from a source "
                   "you fully trust."),
    "low": (GREEN, "safe", "No rat detected", "A few harmless indicators, below the alarm threshold."),
    "clean": (GREEN, "safe", "Clean", "No rat indicators found."),
    "reviewed": (GREEN, "reviewed", "Reviewed by AntiRat",
                 "The AntiRat team reviewed **this exact file** and found nothing malicious. "
                 "Heuristic findings are ignored for it."),
}

MODRINTH = {
    "verified": ("verified", "Published on Modrinth"),
    "not_found": ("warn", "Not on Modrinth"),
    "unknown": ("queue", "Modrinth not checked"),
}


def scan_embed(r: ScanResult, uploader: discord.abc.User | None, bot_user: discord.abc.User | None,
               sandbox_note: str = "") -> discord.Embed:
    colour, icon, title, summary = VERDICT[r.verdict]
    if r.verdict == "suspicious" and r.score >= r.threshold * 3:
        colour = RED
    name = r.name if r.name and r.name != r.file else r.file
    meta = " · ".join(x for x in [
        f"v{r.version}" if r.version else "",
        r.loader.capitalize() if r.loader else "",
        f"MC {clip(r.minecraft, 30)}" if r.minecraft else "",
    ] if x)
    em = discord.Embed(
        colour=colour,
        title=f"{e(icon)}  {title}",
        description=f"{e('jar')} **{clip(name, 80)}**" + (f"\n-# {meta}" if meta else "") + f"\n\n{summary}",
    )
    em.set_author(name=f"Scan · {clip(r.file, 60)}")

    # score bar
    cap = max(r.threshold * 3, r.score)
    marker = " ⟵ threshold " + str(r.threshold) if r.score < r.threshold else ""
    em.add_field(name="Risk score", value=f"`{bar(r.score, cap)}`  **{r.score}** pts{marker}", inline=False)

    mr_icon, mr_text = MODRINTH.get(r.modrinth, MODRINTH["unknown"])
    if r.modrinth == "verified" and r.modrinth_version:
        mr_text += f"\n-# version {clip(r.modrinth_version, 40)}"
    em.add_field(name="Modrinth", value=f"{e(mr_icon)} {mr_text}", inline=True)
    if r.reviewed and not r.blocklisted:
        em.add_field(name="Review", value=f"{e('reviewed')} **{clip(r.reviewed_as or 'Reviewed', 60)}**"
                     + (f"\n-# {clip(r.review_note, 120)}" if r.review_note else ""), inline=True)
    if r.blocklisted:
        em.add_field(name="Blocklist", value=f"{e('rat')} **Listed**\n-# {clip(r.blocklist_note, 150)}", inline=True)
    else:
        em.add_field(name="Blocklist", value=f"{e('safe')} Not listed", inline=True)
    em.add_field(name="Webhooks", value=(f"{e('webhook')} {len(r.webhooks)} found" if r.webhooks else "None"),
                 inline=True)
    vt = r.extra.get("vt")
    if vt is not None:
        if not vt.known:
            vt_text = f"{e('radar')} Unknown file\n-# never uploaded to VirusTotal"
        elif vt.malicious or vt.suspicious:
            vt_text = f"{e('radar')} **{vt.malicious + vt.suspicious}/{vt.total}** engines" + (
                f"\n-# {clip(', '.join(vt.names), 80)}" if vt.names else "")
        else:
            vt_text = f"{e('radar')} 0/{vt.total} engines"
        em.add_field(name="VirusTotal", value=vt_text, inline=True)

    findings = sorted((f for f in r.findings if not f.text.startswith("[external]")),
                      key=lambda f: -f.weight)
    if findings:
        lines = _finding_lines(findings, 1000)
        title = f"Findings ({len(findings)})" + (" - ignored, reviewed file" if r.verdict == "reviewed" else "")
        em.add_field(name=title, value=lines, inline=False)
    if r.webhooks:
        em.add_field(name="Webhook targets", value="\n".join(code(mask_webhook(w)) for w in r.webhooks[:4])
                     + ("\n-# …and more" if len(r.webhooks) > 4 else ""), inline=False)
    if sandbox_note:
        em.add_field(name=f"{e('sandbox')} Sandbox", value=sandbox_note, inline=False)
    em.add_field(name="SHA-256", value=code(r.sha256 or "?"), inline=False)
    if r.error:
        em.add_field(name="Note", value=clip("Could not read the whole jar: " + r.error, 300), inline=False)
    who = f" · checked for {uploader.display_name}" if uploader else ""
    return _footer(em, bot_user, f"AntiRat {r.antirat_version} · rules v{r.rules}{who} · {DISCLAIMER}")


def _finding_lines(findings: list[Finding], limit: int) -> str:
    # group identical messages (same rule in many classes)
    grouped: "OrderedDict[str, list[Finding]]" = OrderedDict()
    for f in findings:
        grouped.setdefault(f.message, []).append(f)
    out: list[str] = []
    for msg, fs in grouped.items():
        f = fs[0]
        where = f.location.split("/")[-1] if f.location else ""
        extra = f" ×{len(fs)}" if len(fs) > 1 else ""
        nested = f" · in {clip(f.nested, 30)}" if f.nested else ""
        line = f"{e(f.kind)} `+{f.weight:<2}` {clip(msg, 120)}{extra}" + (f"\n-# {code(where)}{nested}" if where else "")
        if sum(len(x) + 1 for x in out) + len(line) > limit - 30:
            out.append(f"-# …and {len(grouped) - len(out)} more in the report")
            break
        out.append(line)
    return "\n".join(out)


def scan_progress_embed(filename: str, step: str) -> discord.Embed:
    return discord.Embed(colour=GREY, title=f"{e('scan')}  Scanning…",
                         description=f"**{clip(filename, 80)}**\n-# {step}")


_HINTS: list[tuple[str, str]] = [
    (r"file too large", "Upload a smaller file, or post a download link instead (`/scan-url`)."),
    (r"expired", "Upload the file again - uploads are kept for 2 hours."),
    (r"scanner not ready|java", "The scanner is starting or updating. Try again in a minute."),
    (r"timed? ?out|timeout", "It took too long. Try again; big or heavily obfuscated mods can take longer."),
    (r"http (403|404|410)", "The link did not lead to a file. Copy the direct download link (right-click the download button)."),
    (r"not on the allow list|only https links", "Only links to known download sites are scanned (Modrinth, CurseForge, GitHub, Discord …)."),
    (r"does not point to a jar", "The link has to end in a .jar download."),
    (r"bad ?zip|not a zip|zip file", "This is not a valid .jar - the file is damaged or not a mod."),
    (r"worker answered|connection refused|cannot connect|sandbox is not|offline", "The sandbox is offline right now. The team gets an alarm; please try again later."),
    (r"limit reached|slow down", "You hit the limit for now - wait a few minutes."),
]


def friendly(reason: str) -> str:
    """The error plus what the user can do about it."""
    reason = str(reason or "unknown error").strip()
    for rx, hint in _HINTS:
        if re.search(rx, reason, re.I):
            return f"{clip(reason, 300)}\n{e('help')} {hint}"
    return f"{clip(reason, 300)}\n{e('help')} Try again. If it keeps happening, tell the server staff (or use /report)."


def scan_error_embed(filename: str, reason: str) -> discord.Embed:
    return discord.Embed(colour=GREY, title=f"{e('warn')}  Scan failed",
                         description=f"**{clip(filename, 80)}**\n{friendly(reason)}")


def removed_notice(r: ScanResult, author: discord.abc.User) -> str:
    """Top line of a result card when the message with the file was deleted."""
    what = "a known rat" if r.blocklisted else "highly suspicious"
    return (f"### {e('danger')} Dangerous file removed\n{author.mention} posted **{clip(r.file, 80)}**. AntiRat rates it as "
            f"**{what}** ({r.score} pts), so the message was removed to protect others.\n"
            f"-# Downloaded this mod somewhere? Use `/hacked` right now.")


def removed_embed(r: ScanResult, author: discord.abc.User) -> discord.Embed:
    em = discord.Embed(colour=RED, title=f"{e('danger')}  Dangerous file removed",
                       description=f"{author.mention} posted **{clip(r.file, 80)}**. AntiRat rates it as "
                                   f"**{'a known rat' if r.blocklisted else 'highly suspicious'}** ({r.score} pts), "
                                   f"so the message was removed to protect others.\n\n"
                                   f"Did you download this mod somewhere? Read {e('help')} `/hacked`.")
    return em


# ---------------------------------------------------------------------------------------- sandbox

def public_report_url(sha: str) -> str:
    """Link to the dashboard's public result page, when DASHBOARD_PUBLIC_REPORTS and DASHBOARD_URL are set."""
    base = os.environ.get("DASHBOARD_URL", "").strip().rstrip("/")
    on = os.environ.get("DASHBOARD_PUBLIC_REPORTS", "").strip().lower() in ("1", "true", "yes", "on")
    if not (on and base.startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", sha or "")):
        return ""
    return f"{base}/r/{sha}"


def sandbox_embed(rep: "SandboxReport", bot_user: discord.abc.User | None, full: bool = False) -> discord.Embed:
    colour = {"malicious": RED, "suspicious": YELLOW, "nothing": GREEN, "failed": GREY}[rep.verdict]
    title = {
        "malicious": f"{e('danger')}  Malicious behaviour observed",
        "suspicious": f"{e('warn')}  Suspicious behaviour observed",
        "nothing": f"{e('safe')}  Nothing malicious observed",
        "failed": f"{e('warn')}  Inconclusive - the mod did not run",
    }[rep.verdict]
    em = discord.Embed(colour=colour, title=title, description=f"**{clip(rep.mod_name, 80)}**\n{rep.summary}")
    em.set_author(name=f"Sandbox · {clip(rep.file, 60)}")
    link = public_report_url(rep.raw.get("sha256", ""))
    if link:
        em.url = link  # the title opens the public result page

    em.add_field(name=f"{e('token')} Session token (decoy)", value=rep.token_line, inline=False)
    if rep.exfiltration:
        em.add_field(name=f"{e('webhook')} Data sent out", value=_lines(rep.exfiltration, 6, full), inline=False)
    if rep.hosts:
        em.add_field(name=f"{e('network')} Contacted ({len(rep.hosts)})", value=_lines(rep.hosts, 8, full),
                     inline=False)
    if rep.sensitive_files:
        em.add_field(name=f"{e('file')} Sensitive files read", value=_lines(rep.sensitive_files, 6, full),
                     inline=False)
    if rep.probes:
        em.add_field(name=f"{e('eye')} Looked for", value=_lines(rep.probes, 5, full), inline=False)
    if rep.processes:
        em.add_field(name=f"{e('process')} Programs started", value=_lines(rep.processes, 5, full), inline=False)
    if rep.persistence:
        em.add_field(name=f"{e('lock')} Persistence / dropped files", value=_lines(rep.persistence, 5, full),
                     inline=False)
    if rep.timeline and rep.verdict in ("malicious", "suspicious"):
        em.add_field(name=f"{e('clock')} Timeline", value=_lines(rep.timeline, 6, full), inline=False)
    if rep.extra:
        em.add_field(name=f"{e('eye')} Extra checks", value=_lines(rep.extra, 5, full), inline=False)
    em.add_field(name="Game", value=rep.game_line, inline=False)
    note = f"Isolated sandbox · no internet · {rep.seconds}s"
    if rep.cached_at:
        note = f"Same file analysed {time.strftime('%Y-%m-%d', time.gmtime(rep.cached_at))} · cached result"
    return _footer(em, bot_user, f"{note} · {DISCLAIMER}")


def _lines(items: list[str], n: int, full: bool) -> str:
    n = 25 if full else n
    shown = items[:n]
    text = "\n".join(shown)
    if len(items) > n:
        text += f"\n-# …and {len(items) - n} more (staff log)"
    return clip(text, 1024)


def sandbox_queued_embed(filename: str, position: int) -> discord.Embed:
    where = "starting now" if position <= 1 else f"position **{position}** in the queue"
    return discord.Embed(colour=GREY, title=f"{e('queue')}  Sandbox queued",
                         description=f"**{clip(filename, 80)}** - {where}.\n-# The game runs isolated and offline, "
                                     f"joins a world and is watched for a few minutes. You'll get the report here.")


# --------------------------------------------------------------------------------------- lookups

def hash_embed(query: str, note: str | None, rules: int, bot_user: discord.abc.User | None,
               trusted: dict[str, str] | None = None) -> discord.Embed:
    if note is None and trusted is not None:
        em = discord.Embed(colour=GREEN, title=f"{e('reviewed')}  Reviewed by AntiRat",
                           description=f"{code(query)}\nwas reviewed by the AntiRat team.")
        em.add_field(name="Mod", value=f"**{clip(trusted.get('modId') or '?', 60)}** {clip(trusted.get('version', ''), 40)}",
                     inline=True)
        if trusted.get("note"):
            em.add_field(name="Review", value=clip(trusted["note"], 300), inline=True)
        em.add_field(name="Good to know", value="Only this exact file is reviewed. Another version or a re-upload has a "
                                                "different hash.", inline=False)
        return _footer(em, bot_user, f"Reviewed list · rules v{rules}")
    if note is not None:
        family, _, rest = note.partition(":")
        source = ""
        if "[" in rest and rest.endswith("]"):
            rest, _, source = rest[:-1].rpartition("[")
        em = discord.Embed(colour=RED, title=f"{e('rat')}  Known rat",
                           description=f"{code(query)}\nis on the AntiRat blocklist.")
        em.add_field(name="Family", value=f"**{clip(family.strip(), 100)}**", inline=True)
        if rest.strip():
            em.add_field(name="File / stage", value=clip(rest.strip(), 300), inline=True)
        if source:
            em.add_field(name="Source", value=clip(source.strip(), 300), inline=False)
        em.add_field(name="What now?", value=f"Delete the file. If you ran it: {e('help')} `/hacked`.", inline=False)
    else:
        em = discord.Embed(colour=GREEN, title=f"{e('safe')}  Not on the blocklist",
                           description=f"{code(query)}\nis not a known rat hash.\n\n-# That does not prove the file is "
                                       f"safe - new rats get new hashes every build. Use `/scan` for a full check.")
    return _footer(em, bot_user, f"Blocklist · rules v{rules}")


# ----------------------------------------------------------------------------------------- reports

def report_embed(data: dict[str, Any], author: discord.abc.User, scan: ScanResult | None) -> discord.Embed:
    em = discord.Embed(colour=PURPLE, title=f"{e('report')}  Rat report: {clip(data['mod'], 80)}",
                       description=clip(data.get("details") or "*No details given.*", 1500))
    if data.get("link"):
        em.add_field(name="Where it was found", value=clip(data["link"], 300), inline=False)
    if data.get("sha256"):
        em.add_field(name="SHA-256", value=code(data["sha256"]), inline=False)
    if scan:
        colour, icon, title, _ = VERDICT[scan.verdict]
        em.add_field(name="Static scan", value=f"{e(icon)} {title} · **{scan.score}** pts", inline=True)
        em.add_field(name="Modrinth", value=MODRINTH.get(scan.modrinth, MODRINTH["unknown"])[1], inline=True)
    em.add_field(name="Status", value=f"{e('queue')} Waiting for a moderator", inline=False)
    em.set_author(name=f"Reported by {author.display_name}", icon_url=author.display_avatar.url)
    em.timestamp = _now()
    return em


# ----------------------------------------------------------------------------------------- reviews

REVIEW_STATUS = {
    "pending": (PURPLE, "queue", "Waiting for a reviewer"),
    "approved": (GREEN, "reviewed", "Reviewed"),
    "rejected": (RED, "danger", "Rejected"),
    "info": (YELLOW, "warn", "More information needed"),
}


def review_request_embed(data: dict[str, Any], author: discord.abc.User, scan: ScanResult | None,
                         origin: str = "") -> discord.Embed:
    """The review request post. Its fields are read back when a reviewer decides - keep the names stable."""
    em = discord.Embed(colour=PURPLE, title=f"{e('star')}  Review request: {clip(data['mod'], 80)}",
                       description=clip(data.get("notes") or "*No notes.*", 1000))
    em.add_field(name="Mod", value=f"{clip(data['mod'], 80)} (`{clip(data.get('mod_id') or '?', 60)}`)", inline=True)
    em.add_field(name="Version", value=clip(data.get("version") or "?", 60), inline=True)
    em.add_field(name="Developer", value="Yes (claimed)" if data.get("developer") else "No", inline=True)
    em.add_field(name="Official page", value=clip(data.get("link") or "-", 300), inline=False)
    em.add_field(name="SHA-256", value=code(data.get("sha256", "")), inline=False)
    if data.get("sha1"):
        em.add_field(name="SHA-1", value=code(data["sha1"]), inline=False)
    if scan:
        _, icon, title, _ = VERDICT[scan.verdict]
        em.add_field(name="Static scan", value=f"{e(icon)} {title} · **{scan.score}** pts", inline=True)
        em.add_field(name="Modrinth", value=MODRINTH.get(scan.modrinth, MODRINTH["unknown"])[1], inline=True)
        vt = scan.extra.get("vt")
        if vt is not None:
            em.add_field(name="VirusTotal", value=(f"{vt.malicious + vt.suspicious}/{vt.total} engines" if vt.known
                                                   else "unknown file"), inline=True)
    _, icon, text = REVIEW_STATUS["pending"]
    em.add_field(name="Status", value=f"{e(icon)} {text}", inline=False)
    em.set_author(name=f"Requested by {author.display_name}" + (f" · from {origin}" if origin else ""),
                  icon_url=author.display_avatar.url)
    em.set_footer(text=f"requester:{author.id}")
    em.timestamp = _now()
    return em


def reviewed_announce_embed(entry: dict[str, str], sha: str, bot_user: discord.abc.User | None) -> discord.Embed:
    mod = entry.get("modId") or "?"
    em = discord.Embed(colour=GREEN, title=f"{e('reviewed')}  {clip(mod, 60)} {clip(entry.get('version', ''), 40)}",
                       description="This exact file was reviewed by the AntiRat team. AntiRat now shows it with a "
                                   f"{e('star')} and no longer warns about it.")
    em.add_field(name="SHA-256", value=code(sha), inline=False)
    if entry.get("note"):
        auto = "auto-reviewed" in entry["note"].lower()
        em.add_field(name=f"{e('partner') if auto else e('check')} Review", value=clip(entry["note"], 300), inline=False)
    return _footer(em, bot_user, "Reviewed ≠ guaranteed · only this exact file")


def reviews_info_embed(github_repo: str) -> discord.Embed:
    em = discord.Embed(colour=GREEN, title=f"{e('reviewed')}  Reviewed by AntiRat",
                       description="Every file posted here was checked by the AntiRat team. Installs of AntiRat "
                                   "download the signed list automatically and show these files with a "
                                   f"{e('star')} - no more false alarms.")
    em.add_field(name=f"{e('hash')} Exact files only", value="A review covers one SHA-256. A rat can copy a mod's "
                                                            "name, but not its hash. Every version is reviewed on "
                                                            "its own.", inline=False)
    em.add_field(name=f"{e('star')} Request a review", value="`/verify-request` with the jar and the official download "
                                                            "page - or **Request review** in AntiRat.", inline=False)
    em.add_field(name=f"{e('partner')} Trusted developers", value="Developers with regular releases can become "
                                                                "trusted developers: new Modrinth files with a clean "
                                                                "scan are reviewed automatically.", inline=False)
    em.add_field(name=f"{e('revoke')} Revoked", value="If a reviewed file turns out to be malicious, the review is "
                                                     "revoked and the file goes on the blocklist - the blocklist "
                                                     "always wins.", inline=False)
    em.set_footer(text=f"github.com/{github_repo} · Reviewed ≠ guaranteed")
    return em


def invite_embed(bot_user: discord.abc.User | None, add_url: str | None, community: str,
                 app_url: str | None = None) -> discord.Embed:
    em = discord.Embed(colour=BRAND, title=f"{e('invite')}  AntiRat everywhere",
                       description="Protect your own server: the bot scans every jar people post, removes known rats, "
                                   "stops leaked tokens and webhooks, and runs suspicious mods in an isolated sandbox.")
    if add_url:
        em.add_field(name=f"{e('server')} Add the bot", value="Works without setup - drop a `.jar` or use `/scan`. "
                                                             "Results show a link to the AntiRat community.",
                     inline=False)
    if app_url:
        em.add_field(name=f"{e('scan')} Use it everywhere", value="Add AntiRat to *your apps*: `/scan` and "
                                                               "right-click → Apps → **Scan with AntiRat** then work "
                                                               "in DMs and on servers without the bot.", inline=False)
    if community:
        em.add_field(name=f"{e('chat')} AntiRat community", value="Help after a rat, review requests, release news.",
                     inline=False)
    return _footer(em, bot_user, "Free · open source")


def trusted_devs_embed(projects: list[str], bot_user: discord.abc.User | None) -> discord.Embed:
    em = discord.Embed(colour=PURPLE, title=f"{e('partner')}  Trusted developers",
                       description="\n".join(f"{e('partner')} {clip(p, 120)}" for p in projects[:40])
                       or "*None yet.* Add one with `/trusted-dev add`.")
    em.add_field(name="How it works", value="Once a day, new Modrinth files of these projects are scanned. Clean files "
                                            "are reviewed automatically, flagged ones get an issue for a human.",
                 inline=False)
    return _footer(em, bot_user, "src/main/rules/trusted-developers.txt")


# ---------------------------------------------------------------------------------- info commands

def about_embed(bot_user: discord.abc.User | None, repo: str, scanner_version: str, rules: int,
                sandbox: bool) -> discord.Embed:
    em = discord.Embed(colour=BRAND, title=f"{e('logo')}  AntiRat",
                       description="Protection against rat mods that steal Minecraft and Discord accounts.\n"
                                   "Fabric mod for Minecraft 26.3 + standalone scanner for every launcher.")
    em.add_field(name=f"{e('scan')} Scanner",
                 value="Bytecode rules, string decryption, precise data flow, obfuscation & hidden programs, "
                       "Modrinth check, blocklist",
                 inline=False)
    em.add_field(name=f"{e('token')} Token protection",
                 value="Mods get a decoy session token - the real one only goes to Mojang's login", inline=False)
    em.add_field(name=f"{e('network')} Network guard",
                 value="Blocks webhooks, Telegram bots, paste & upload sites; detects token leaks", inline=False)
    em.add_field(name=f"{e('lock')} Hardened mode",
                 value="Java agent: raw sockets, Netty, Discord/browser files, PowerShell, the command line and "
                       "dangerous native calls are guarded too", inline=False)
    em.add_field(name=f"{e('server')} This bot", value=f"Scanner **{scanner_version or '?'}** · rules **v{rules}** · sandbox "
                                         f"**{'on' if sandbox else 'off'}**", inline=False)
    return _footer(em, bot_user, f"github.com/{repo}")


def help_embed(bot_user: discord.abc.User | None, sandbox: bool) -> discord.Embed:
    em = discord.Embed(colour=BLUE, title=f"{e('logo')}  Commands")
    em.add_field(name=f"{e('scan')} `/scan`", value="Check a mod jar for rats" +
                 (" (+ sandbox run if suspicious)" if sandbox else ""), inline=False)
    if sandbox:
        em.add_field(name=f"{e('sandbox')} `/sandbox`",
                     value="Run a jar in the isolated, offline Minecraft sandbox and see what it does", inline=False)
    em.add_field(name=f"{e('link')} `/scan-url`", value="Check a jar behind a download link without downloading it",
                 inline=False)
    em.add_field(name=f"{e('info')} Right-click → Apps → Scan with AntiRat",
                 value="Check the jar or download link in any message - only you see the result", inline=False)
    em.add_field(name=f"{e('hash')} `/hash`", value="Look up a SHA-256 or SHA-1 on the blocklist", inline=False)
    em.add_field(name=f"{e('report')} `/report`", value="Report a rat - moderators review it", inline=False)
    em.add_field(name=f"{e('star')} `/verify-request`", value="Ask the team to review a mod file (★ in AntiRat, "
                                                             "no false alarms)", inline=False)
    em.add_field(name=f"{e('help')} `/hacked`", value="Step-by-step guide if you ran a rat", inline=False)
    em.add_field(name=f"{e('ticket')} Private help", value="Button in #i-got-ratted opens a private thread with the "
                                                          "moderators", inline=False)
    em.add_field(name=f"{e('folder')} Staff: `/panel` · `/language` · `/setup`",
                 value="Info panel with buttons, German or English results, server layout (incl. #scan-archive)",
                 inline=False)
    em.add_field(name=f"{e('logo')} `/about` · `/download` · `/stats` · `/status` · `/invite`",
                 value="Info, official download, statistics, is everything working, add the bot / join us",
                 inline=False)
    return _footer(em, bot_user, "Tip: just drop a .jar or a download link into #scan-a-mod")


HACKED_STEPS = [
    ("Close the game & remove the mod", "Quit Minecraft and delete (or quarantine) the mod. Check your other "
                                        "instances and launchers too - rats like to copy themselves."),
    ("Change your Microsoft password", "From a trusted device. Use a new password you don't use anywhere else."),
    ("Sign out everywhere", "account.microsoft.com → Security → Advanced security options → "
                            "**Sign me out everywhere**. This kills stolen Minecraft session tokens."),
    ("Reset your Discord token", "Change your Discord password - that resets the token a rat may have stolen. "
                                 "Then check Settings → Devices and log out unknown sessions."),
    ("Browser passwords & 2FA", "If the mod read browser data: change important passwords (email first!) and turn "
                                "on two-factor authentication everywhere."),
    ("Scan your PC", "Run a full antivirus scan (e.g. Microsoft Defender Offline). Check Task Manager → Startup for "
                     "unknown entries. Then `/report` the mod so others are protected."),
]


def hacked_embed(bot_user: discord.abc.User | None) -> discord.Embed:
    em = discord.Embed(colour=RED, title=f"{e('help')}  I think I got ratted - what now?",
                       description="Do these steps **in this order**. Never send anyone your password, token or "
                                   "codes - staff will never ask for them.")
    for i, (title, text) in enumerate(HACKED_STEPS, 1):
        em.add_field(name=f"{i}. {title}", value=text, inline=False)
    em.add_field(name=f"{e('ticket')} Need help?", value="Press **Get private help** below - only you and the moderators "
                                                      "will see the thread.", inline=False)
    return _footer(em, bot_user, "Stay calm - acting fast makes stolen tokens useless")


def ticket_embed(user: discord.abc.User, done: set[int]) -> discord.Embed:
    em = discord.Embed(colour=RED, title=f"{e('ticket')}  Private help for {user.display_name}",
                       description="Only you and the moderators can see this thread.\n\n"
                                   "Work through the steps and tick them off with the buttons below. Tell us which "
                                   "mod you ran and where you got it - **never** send passwords, tokens or codes.")
    for i, (title, text) in enumerate(HACKED_STEPS):
        mark = e("check") if i in done else e("uncheck")
        em.add_field(name=f"{mark}  {i + 1}. {title}", value=text, inline=False)
    em.set_footer(text=f"{len(done)}/{len(HACKED_STEPS)} steps done")
    return em


def done_steps(embed: discord.Embed) -> set[int]:
    return {i for i, f in enumerate(embed.fields) if f.name.startswith(e("check"))}


def stats_embed(stats: dict[str, int], bot_user: discord.abc.User | None) -> discord.Embed:
    em = discord.Embed(colour=BLUE, title=f"{e('logo')}  Statistics")
    em.add_field(name=f"{e('scan')} Jars scanned", value=f"**{stats.get('scans', 0):,}**", inline=True)
    em.add_field(name=f"{e('danger')} Rats found", value=f"**{stats.get('rats', 0):,}**", inline=True)
    em.add_field(name=f"{e('warn')} Suspicious", value=f"**{stats.get('suspicious', 0):,}**", inline=True)
    em.add_field(name=f"{e('sandbox')} Sandbox runs", value=f"**{stats.get('sandbox', 0):,}**", inline=True)
    em.add_field(name=f"{e('report')} Reports", value=f"**{stats.get('reports', 0):,}**", inline=True)
    em.add_field(name=f"{e('token')} Leaks stopped", value=f"**{stats.get('leaks', 0):,}**", inline=True)
    em.add_field(name=f"{e('ticket')} Help threads", value=f"**{stats.get('tickets', 0):,}**", inline=True)
    return _footer(em, bot_user, "Counted by this bot")


def download_embed(bot_user: discord.abc.User | None, repo: str, version: str) -> discord.Embed:
    em = discord.Embed(colour=BRAND, title=f"{e('download')}  Download AntiRat",
                       description=f"Latest version: **{version or 'see GitHub'}**\n\n"
                                   f"Only download from the official GitHub releases. Each release has a "
                                   f"`.sha256` file and a GitHub build attestation - AntiRat itself warns you if "
                                   f"your copy was modified.")
    em.add_field(name=f"{e('jar')} Mod", value="Put the jar into your `mods` folder (Fabric, MC 26.3).", inline=True)
    em.add_field(name=f"{e('scan')} Scanner", value="Double-click the same jar to scan all launchers.", inline=True)
    return _footer(em, bot_user, f"github.com/{repo}/releases")


def release_embed(rel: dict[str, Any], bot_user: discord.abc.User | None) -> discord.Embed:
    body = rel.get("body") or ""
    em = discord.Embed(colour=GREEN, title=f"{e('update')}  AntiRat {rel.get('tag_name', '')} released",
                       url=rel.get("html_url"), description=clip(body, 1500) or "A new version is available.")
    for a in rel.get("assets", [])[:3]:
        if a.get("name", "").endswith(".jar"):
            em.add_field(name="Download", value=f"[{a['name']}]({a['browser_download_url']})", inline=True)
    return _footer(em, bot_user, "Verify: gh attestation verify <jar> --repo " + rel.get("html_url", "").split("/releases")[0].replace("https://github.com/", ""))


def rules_update_embed(message: str, url: str, rules: int, added: int, bot_user: discord.abc.User | None,
                       reviewed: int = 0) -> discord.Embed:
    em = discord.Embed(colour=BLUE, title=f"{e('update')}  {'Blocklist' if added or not reviewed else 'Rules'} updated",
                       url=url,
                       description=f"{clip(message, 300)}\n\n"
                                   f"Every AntiRat install downloads the signed update on its next start.")
    em.add_field(name="Rules", value=f"v{rules}", inline=True)
    if added:
        em.add_field(name=f"{e('rat')} New hashes", value=str(added), inline=True)
    if reviewed:
        em.add_field(name=f"{e('reviewed')} Newly reviewed", value=str(reviewed), inline=True)
    return _footer(em, bot_user, "Signed with the AntiRat release key")


# ------------------------------------------------------------------------------------ setup panels

def welcome_embed(guild: discord.Guild, channels: dict[str, str]) -> discord.Embed:
    em = discord.Embed(colour=BRAND, title=f"{e('logo')}  Welcome to {guild.name}",
                       description="The home of **AntiRat** - protection against rat mods that steal Minecraft and "
                                   "Discord accounts.")
    em.add_field(name="1 · Read the rules", value=channels.get("rules", "#rules"), inline=True)
    em.add_field(name="2 · Verify", value=channels.get("verify", "#verify"), inline=True)
    em.add_field(name="3 · Pick your pings", value=channels.get("roles", "#roles"), inline=True)
    em.add_field(name=f"{e('scan')} Got a suspicious mod?",
                 value=f"Drop it into {channels.get('scan', '#scan-a-mod')} or use `/scan`.", inline=False)
    em.add_field(name=f"{e('help')} Think you got ratted?",
                 value=f"Read {channels.get('ratted', '#i-got-ratted')} or use `/hacked` - right now.", inline=False)
    return em


def rules_embed() -> discord.Embed:
    em = discord.Embed(colour=BRAND, title="📜  Server rules")
    for i, (title, text) in enumerate(layout.RULES, 1):
        em.add_field(name=f"{i} · {title}", value=text, inline=False)
    em.set_footer(text="Breaking the rules can lead to a timeout or ban. Staff decisions are final.")
    return em


def verify_embed() -> discord.Embed:
    return discord.Embed(colour=GREEN, title=f"{e('safe')}  Verify",
                         description="Press the button below to unlock the server.\n\n"
                                     "By verifying you agree to the rules. Staff will **never** DM you asking for "
                                     "passwords, tokens or to run a file.")


def roles_embed() -> discord.Embed:
    em = discord.Embed(colour=BLUE, title=f"{e('bell')}  Notification roles",
                       description="Toggle the pings you want. Press again to remove.")
    em.add_field(name=f"{e('update')} Release Pings", value="New AntiRat versions", inline=True)
    em.add_field(name=f"{e('rat')} Rule Update Pings", value="New rats on the blocklist", inline=True)
    return em


def faq_embed() -> discord.Embed:
    em = discord.Embed(colour=BLUE, title="❓  Frequently asked questions")
    for q, a in layout.FAQ:
        em.add_field(name=q, value=a, inline=False)
    return em


def scan_info_embed(sandbox: bool, max_mb: int) -> discord.Embed:
    em = discord.Embed(colour=BLUE, title=f"{e('scan')}  How to scan a mod",
                       description=f"Drop a `.jar` (max {max_mb} MB) into this channel or use `/scan`.")
    em.add_field(name=f"{e('link')} Links work too", value="Post a download link (Discord, GitHub, Modrinth, CurseForge, "
                                                          "Dropbox) or use `/scan-url` - the bot fetches and checks the "
                                                          "jar so nobody has to download it.", inline=False)
    em.add_field(name="What is checked", value=f"{e('token')} token theft · {e('webhook')} webhooks & bots · "
                                               f"{e('file')} browser/Discord data · {e('process')} hidden programs · "
                                               f"{e('lock')} obfuscation · {e('verified')} Modrinth · "
                                               f"{e('rat')} blocklist · {e('radar')} VirusTotal · "
                                               f"{e('reviewed')} reviewed files", inline=False)
    if sandbox:
        em.add_field(name=f"{e('sandbox')} Sandbox", value="Suspicious jars are also started in an isolated, offline "
                                                          "Minecraft instance with a decoy token.", inline=False)
    em.add_field(name="Good to know", value="Files with a high score are removed automatically so nobody else "
                                            "downloads them. The bot never runs mods on your PC.", inline=False)
    return em


def staff_info_embed() -> discord.Embed:
    return discord.Embed(colour=GREY, title="🛠️  Staff notes",
                         description="• Review posts in the rat-reports forum with the buttons.\n"
                                     "• **Confirm** creates a GitHub issue labelled `confirmed-rat` (if a GitHub "
                                     "token is configured) - the hash then goes on the signed blocklist.\n"
                                     "• Full sandbox reports land in the sandbox log.\n"
                                     "• Review requests: **Approve** creates a GitHub issue labelled `verified` - the "
                                     "file is added to the signed reviewed list and announced in #reviewed-mods. "
                                     "Only approve after looking at the scan, the sandbox and the official page.\n"
                                     "• `/revoke` removes a review, `/trusted-dev` manages auto-reviewed projects.\n"
                                     "• Never download reported jars on your own PC.")


def log_embed(title: str, text: str, colour: int = GREY) -> discord.Embed:
    em = discord.Embed(colour=colour, title=title, description=clip(text, 3000))
    em.timestamp = _now()
    return em


__all__ = [n for n in dir() if n.endswith("_embed")] + ["plural"]
