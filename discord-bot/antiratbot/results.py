"""Scan and sandbox results as Discord "Components V2" cards.

One card per result: a picture (cards.result_card) at the top, the verdict and a short summary, the three most
important facts and buttons. Everything else sits behind "Details", which opens the full report only for the person
who clicks (paged, kept on disk so it still works after a restart).

The sandbox has a single live message: queued -> starting -> in the world -> analysing (progress bar), which turns
into the result card with the last picture of the game screen.
"""
from __future__ import annotations

import io
import json
import logging
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import discord

from . import cards, embeds, i18n
from .antirat import ScanResult, mask_webhook
from .theme import BLUE, GREEN, GREY, RED, YELLOW, clip, code, e, emoji_bar, partial, plural
from .views import ReportButton, SandboxButton

if TYPE_CHECKING:
    from .bot import AntiRatBot
    from .sandbox import SandboxReport

log = logging.getLogger("antirat.results")

KEEP_DETAILS = 3000
FINDINGS_PER_PAGE = 12
ITEMS_PER_PAGE = 15


def _t(lang: str):
    return lambda s: i18n.word(s, lang)


def _bar_colour(colour: int) -> str:
    return {RED: "r", YELLOW: "y", GREEN: "g", BLUE: "b"}.get(colour, "b")


# ------------------------------------------------------------------------------------------ details store

class DetailsStore:
    """Full reports behind the "Details" button: data/details/<kind>-<key>.json (list of embed dicts)."""

    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, kind: str, key: str) -> Path:
        return self.root / f"{kind}-{key}.json"

    def save(self, kind: str, key: str, pages: list[discord.Embed]) -> None:
        try:
            self._path(kind, key).write_text(json.dumps([p.to_dict() for p in pages]), encoding="utf-8")
            files = sorted(self.root.glob("*.json"), key=lambda p: p.stat().st_mtime)
            for old in files[:-KEEP_DETAILS]:
                old.unlink(missing_ok=True)
        except OSError as ex:
            log.warning("details not stored: %s", ex)

    def load(self, kind: str, key: str) -> list[discord.Embed]:
        try:
            data = json.loads(self._path(kind, key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [discord.Embed.from_dict(d) for d in data]


class Pager(discord.ui.View):
    """Ephemeral page flipper for the details (not persistent - the details message itself is temporary)."""

    def __init__(self, pages: list[discord.Embed]):
        super().__init__(timeout=900)
        self.pages, self.i = pages, 0
        self.prev.emoji, self.next.emoji = "◀️", "▶️"
        self._sync()

    def _sync(self) -> None:
        self.prev.disabled = self.i == 0
        self.next.disabled = self.i >= len(self.pages) - 1
        self.where.label = f"{self.i + 1} / {len(self.pages)}"

    @discord.ui.button(style=discord.ButtonStyle.secondary)
    async def prev(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        self.i = max(0, self.i - 1)
        self._sync()
        await interaction.response.edit_message(embed=self.pages[self.i], view=self)

    @discord.ui.button(style=discord.ButtonStyle.secondary, disabled=True)
    async def where(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await interaction.response.defer()

    @discord.ui.button(style=discord.ButtonStyle.secondary)
    async def next(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        self.i = min(len(self.pages) - 1, self.i + 1)
        self._sync()
        await interaction.response.edit_message(embed=self.pages[self.i], view=self)


class DetailsButton(discord.ui.DynamicItem[discord.ui.Button], template=r"ar:det:(?P<kind>scan|sbx):(?P<key>[0-9a-f]{12,64})"):
    def __init__(self, kind: str, key: str, label: str = "Details") -> None:
        super().__init__(discord.ui.Button(label=label, style=discord.ButtonStyle.secondary,
                                           custom_id=f"ar:det:{kind}:{key}", emoji=partial("info")))
        self.kind, self.key = kind, key

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match: re.Match[str]):
        return cls(match["kind"], match["key"])

    async def callback(self, interaction: discord.Interaction) -> None:
        bot: "AntiRatBot" = interaction.client  # type: ignore[assignment]
        pages = bot.details.load(self.kind, self.key)
        lang = i18n.lang_of(bot, interaction.guild)
        if not pages:
            await interaction.response.send_message(
                i18n.tr(f"{e('queue')} The full report is no longer stored - scan the file again for a fresh one.", lang),
                ephemeral=True)
            return
        for p in pages:
            i18n.localize(p, lang)
        if len(pages) == 1:
            await interaction.response.send_message(embed=pages[0], ephemeral=True)
        else:
            await interaction.response.send_message(embed=pages[0], view=Pager(pages), ephemeral=True)


# ------------------------------------------------------------------------------------------ scan

SHORT_VERDICT = {"rat": "Known rat", "suspicious": "Suspicious", "low": "Low risk", "clean": "Clean",
                 "reviewed": "Reviewed"}


def scan_pages(r: ScanResult, uploader, bot_user, note: str = "", source: str = "") -> list[discord.Embed]:
    """Details: the classic full embed, then every finding (paged)."""
    pages = [embeds.scan_embed(r, uploader, bot_user, note)]
    if source:
        pages[0].add_field(name=f"{e('link')} Source", value=source, inline=False)
    findings = sorted((f for f in r.findings if not f.text.startswith("[external]")), key=lambda f: -f.weight)
    colour = pages[0].colour
    for start in range(0, len(findings), FINDINGS_PER_PAGE):
        chunk = findings[start:start + FINDINGS_PER_PAGE]
        lines = []
        for f in chunk:
            where = f.location.split("/")[-1] if f.location else ""
            lines.append(f"{e(f.kind)} `+{f.weight:<2}` {clip(f.message, 160)}" + (f"\n-# {code(where)}" if where else ""))
        em = discord.Embed(colour=colour, title=f"{e('code')}  Findings {start + 1}-{start + len(chunk)} of {len(findings)}",
                           description=clip("\n".join(lines), 4000))
        em.set_author(name=f"Scan · {clip(r.file, 60)}")
        pages.append(em)
    if r.webhooks:
        em = discord.Embed(colour=colour, title=f"{e('webhook')}  Webhook targets ({len(r.webhooks)})",
                           description="\n".join(code(mask_webhook(w)) for w in r.webhooks[:40]))
        pages.append(em)
    return pages


def scan_layout(bot: "AntiRatBot", r: ScanResult, uploader: discord.abc.User | None, *, note: str = "",
                icon: bytes | None = None, lang: str = "en", sandbox: bool = False, community: str = "",
                notice: str = "", source: str = "") -> tuple[discord.ui.LayoutView, list[tuple[str, bytes]]]:
    """notice: shown above everything (e.g. "dangerous file removed"), source: where the file came from (link)."""
    T = _t(lang)
    colour, icon_key, title, summary = embeds.VERDICT[r.verdict]
    if r.verdict == "suspicious" and r.score >= r.threshold * 3:
        colour = RED
    name = r.name if r.name and r.name != r.file else r.file
    meta = " · ".join(x for x in [f"v{r.version}" if r.version else "", r.loader.capitalize() if r.loader else "",
                                  f"MC {clip(r.minecraft, 30)}" if r.minecraft else ""] if x)
    cap = max(r.threshold * 3, r.score, 1)
    files: list[tuple[str, bytes]] = []
    container = discord.ui.Container(accent_colour=colour)
    if notice:
        container.add_item(discord.ui.TextDisplay(notice))
        container.add_item(discord.ui.Separator())

    chips = []
    if r.webhooks:
        chips.append(plural(len(r.webhooks), "webhook"))
    if r.modrinth == "verified":
        chips.append("on Modrinth")
    elif r.modrinth == "not_found":
        chips.append("not on Modrinth")
    if r.blocklisted:
        chips.insert(0, "blocklisted")
    png = cards.result_card(kind="Scan", title=name, subtitle=meta or r.file, verdict=T(SHORT_VERDICT[r.verdict]),
                            colour=colour, icon=icon, score=r.score, cap=cap,
                            score_text=f"{r.score} pts · threshold {r.threshold}", chips=[T(c) for c in chips])
    if png:
        files.append(("result.png", png))
        container.add_item(discord.ui.MediaGallery(discord.MediaGalleryItem("attachment://result.png",
                                                                            description=f"{T(title)} · {name}")))
    head = f"## {e(icon_key)} {T(title)}\n**{clip(name, 80)}**" + (f"\n-# {meta}" if meta and not png else "") + f"\n{T(summary)}"
    if icon and not png:
        files.append(("icon.png", icon))
        container.add_item(discord.ui.Section(discord.ui.TextDisplay(head),
                                              accessory=discord.ui.Thumbnail("attachment://icon.png")))
    else:
        container.add_item(discord.ui.TextDisplay(head))

    bar_c = _bar_colour(colour)
    facts = [f"{emoji_bar(r.score, cap, bar_c)}  **{r.score}** {T('pts')} · {T('threshold')} {r.threshold}"]
    mr_icon, mr_text = embeds.MODRINTH.get(r.modrinth, embeds.MODRINTH["unknown"])
    line2 = [f"{e(mr_icon)} {T(mr_text)}",
             f"{e('rat')} **{T('Listed')}**" if r.blocklisted else f"{e('safe')} {T('Not on the blocklist')}",
             f"{e('webhook')} {plural(len(r.webhooks), 'webhook')}" if r.webhooks else ""]
    vt = r.extra.get("vt")
    if vt is not None and vt.known:
        line2.append(f"{e('radar')} VirusTotal {vt.malicious + vt.suspicious}/{vt.total}")
    facts.append(" · ".join(x for x in line2 if x))
    if r.reviewed and not r.blocklisted:
        facts.append(f"{e('reviewed')} **{clip(r.reviewed_as or T('Reviewed'), 60)}**")
    if r.blocklisted and r.blocklist_note:
        facts.append(f"-# {clip(r.blocklist_note, 150)}")
    container.add_item(discord.ui.TextDisplay("\n".join(facts)))

    findings = sorted((f for f in r.findings if not f.text.startswith("[external]")), key=lambda f: -f.weight)
    if findings and r.verdict != "reviewed":
        container.add_item(discord.ui.Separator())
        top = embeds._finding_lines(findings[:3], 900)
        more = len({f.message for f in findings}) - 3
        text = f"**{T('Findings')}**\n{top}" + (f"\n-# +{more} {T('more under Details')}" if more > 0 else "")
        container.add_item(discord.ui.TextDisplay(text))
    if source:
        container.add_item(discord.ui.TextDisplay(f"{e('link')} {T('Source')}: {source}"))
    if note:
        container.add_item(discord.ui.TextDisplay(f"{e('sandbox')} {T(note)}"))
    if r.error:
        container.add_item(discord.ui.TextDisplay(f"-# {T('Could not read the whole jar: ')}{clip(r.error, 200)}"))
    container.add_item(discord.ui.Separator(visible=False))
    who = f" · {T('checked for')} {uploader.display_name}" if uploader else ""
    container.add_item(discord.ui.TextDisplay(
        f"-# SHA-256 {code(r.sha256 or '?')}\n-# AntiRat {r.antirat_version} · rules v{r.rules}{who} · {T(embeds.DISCLAIMER)}"))

    row = discord.ui.ActionRow()
    if r.sha256:
        row.add_item(DetailsButton("scan", r.sha256, T("Details")))
        row.add_item(discord.ui.Button(label="VirusTotal", style=discord.ButtonStyle.link,
                                       url=f"https://www.virustotal.com/gui/file/{r.sha256}", emoji=partial("hash")))
        if sandbox:
            b = SandboxButton(r.sha256)
            b.item.label = T("Run in sandbox")
            row.add_item(b)
        rb = ReportButton(r.sha256)
        rb.item.label = T("Report")
        row.add_item(rb)
    if community:
        row.add_item(discord.ui.Button(label="AntiRat Discord", style=discord.ButtonStyle.link, url=community,
                                       emoji=partial("invite")))
    if row.children:
        container.add_item(row)

    view = discord.ui.LayoutView(timeout=None)
    view.add_item(container)
    if r.sha256:
        bot.details.save("scan", r.sha256, scan_pages(r, uploader, bot.user, note, source))
    return view, files


def as_files(attachments: list[tuple[str, bytes]]) -> list[discord.File]:
    """Fresh discord.File objects (a File can only be sent once)."""
    return [discord.File(io.BytesIO(data), filename=name) for name, data in attachments]


# ------------------------------------------------------------------------------------------ sandbox

STAGES = ["Queued", "Starting the game", "In the world", "Analysing"]
SANDBOX_VERDICT = {
    "malicious": (RED, "danger", "Malicious behaviour observed", "Malicious"),
    "suspicious": (YELLOW, "warn", "Suspicious behaviour observed", "Suspicious"),
    "nothing": (GREEN, "safe", "Nothing malicious observed", "Nothing found"),
    "failed": (GREY, "warn", "Inconclusive - the mod did not run", "Inconclusive"),
}


def stage_of(run: dict[str, Any] | None) -> tuple[int, float, str]:
    """(stage index, progress 0..1, detail) from a live run of the worker (None = still waiting in the bot)."""
    if not run:
        return 0, 0.0, ""
    phase = run.get("phase", "queued")
    live = (run.get("live") or {}).get("game") or {}
    seconds = run.get("seconds") or 120
    if phase == "queued":
        return 0, 0.0, run.get("note", "")
    if phase == "analysing":
        return 3, 0.97, ""
    game_phase = str(live.get("phase") or "")
    if live.get("worldJoined") or game_phase in ("world", "watching", "observing"):
        world_at = live.get("worldAt") or 0
        elapsed = float(live.get("elapsed") or 0)
        watched = max(0.0, elapsed - float(world_at or 0))
        frac = min(1.0, watched / max(1, seconds))
        return 2, 0.35 + 0.6 * frac, f"{int(watched)} s / {seconds} s"
    elapsed = float(live.get("elapsed") or 0)
    return 1, min(0.33, 0.05 + elapsed / 600), (f"{int(elapsed)} s" if elapsed else "")


RUNNING_GIF = "running.gif"


def fmt_eta(sec: int, lang: str = "en", now: float | None = None) -> str:
    """Expected end as a Discord timestamp: every client shows it in its own language and counts down by itself
    ("in 3 minutes" / "in 3 Minuten"), so the message does not have to be edited for the countdown."""
    if sec < 45:
        return "gleich fertig" if lang == "de" else "almost done"
    end = int((time.time() if now is None else now) + sec)
    return f"{'fertig' if lang == 'de' else 'ready'} <t:{end}:R>"


def running_files() -> list[tuple[str, bytes]]:
    """The animated picture of a running job (attach once; later edits keep it)."""
    gif = cards.running_gif()
    return [(RUNNING_GIF, gif)] if gif else []


def sandbox_status_layout(display: str, stage: int, progress: float, detail: str = "", *, position: int = 0,
                          seconds: int = 120, lang: str = "en", eta: int | None = None,
                          animated: bool = False) -> discord.ui.LayoutView:
    """animated: the message carries running.gif (running_files()) - shown next to the title while the job runs."""
    T = _t(lang)
    c = discord.ui.Container(accent_colour=BLUE if stage else GREY)
    title = f"### {e('sandbox')} {T('Sandbox')} · {clip(display, 70)}"
    if animated and stage:
        c.add_item(discord.ui.Section(discord.ui.TextDisplay(title),
                                      discord.ui.TextDisplay(f"-# {T('Running in the isolated sandbox')}"),
                                      accessory=discord.ui.Thumbnail(f"attachment://{RUNNING_GIF}",
                                                                     description=T("Sandbox running"))))
    else:
        c.add_item(discord.ui.TextDisplay(title))
    lines = []
    for i, name in enumerate(STAGES):
        mark = e("check") if i < stage else (e("queue") if i == stage else e("uncheck"))
        label = T(name)
        if i == 0 and stage == 0 and position > 1:
            label += f" · {T('position')} {position}"
        if i == stage and detail:
            label += f" · {detail}"
        lines.append(f"{mark} {'**' + label + '**' if i == stage else label}")
    c.add_item(discord.ui.TextDisplay("\n".join(lines)))
    eta_text = f" · {fmt_eta(eta, lang)}" if eta else ""
    c.add_item(discord.ui.TextDisplay(f"{emoji_bar(progress, 1, 'b', 12)}  **{int(progress * 100)}%**{eta_text}"))
    c.add_item(discord.ui.TextDisplay(
        f"-# {T('Isolated · no internet · decoy accounts')} · {T('joins a world, then')} {seconds} s {T('in-game')}"))
    v = discord.ui.LayoutView(timeout=None)
    v.add_item(c)
    return v


def sandbox_pages(rep: "SandboxReport", bot_user) -> list[discord.Embed]:
    pages = [embeds.sandbox_embed(rep, bot_user)]
    colour = pages[0].colour
    for title, items in ((f"{e('network')}  Contacted", rep.hosts), (f"{e('file')}  Sensitive files read", rep.sensitive_files),
                         (f"{e('eye')}  Looked for", rep.probes), (f"{e('process')}  Programs started", rep.processes),
                         (f"{e('clock')}  Timeline", rep.timeline)):
        if len(items) <= 5:
            continue  # already complete on the first page
        for start in range(0, len(items), ITEMS_PER_PAGE):
            chunk = items[start:start + ITEMS_PER_PAGE]
            em = discord.Embed(colour=colour, title=f"{title} ({start + 1}-{start + len(chunk)} of {len(items)})",
                               description=clip("\n".join(chunk), 4000))
            em.set_author(name=f"Sandbox · {clip(rep.file, 60)}")
            pages.append(em)
    return pages


def sandbox_layout(bot: "AntiRatBot", rep: "SandboxReport", *, lang: str = "en", screen: bytes | None = None,
                   icon: bytes | None = None, key: str = "") -> tuple[discord.ui.LayoutView, list[tuple[str, bytes]]]:
    T = _t(lang)
    colour, icon_key, title, short = SANDBOX_VERDICT.get(rep.verdict, SANDBOX_VERDICT["failed"])
    d = rep.raw
    files: list[tuple[str, bytes]] = []
    c = discord.ui.Container(accent_colour=colour)
    tok = d.get("token") or {}
    chips = ["token stolen"] if tok.get("sent") else ["token read"] if tok.get("read") else []
    if (d.get("official") or {}).get("exact"):
        chips.append("official file")
    stats = [("data sent", str(len(rep.exfiltration))), ("hosts", str(len({h.get('host') for h in d.get('http', [])} | set(d.get('dns', []))))),
             ("files read", str(len(rep.sensitive_files))), ("programs", str(len(rep.processes)))]
    g = d.get("game") or {}
    sub = (f"{g.get('observedSeconds') or rep.seconds} s in-game" + (" · joined a world" if g.get("worldJoined") else "")
           if g.get("started") else T("did not start"))
    png = cards.result_card(kind="Sandbox", title=rep.mod_name, subtitle=sub, verdict=T(short), colour=colour, icon=icon,
                            chips=[T(x) for x in chips], stats=[(T(a), b) for a, b in stats])
    if png:
        files.append(("sandbox.png", png))
        c.add_item(discord.ui.MediaGallery(discord.MediaGalleryItem("attachment://sandbox.png",
                                                                    description=f"{T(title)} · {rep.mod_name}")))
    c.add_item(discord.ui.TextDisplay(f"## {e(icon_key)} {T(title)}\n**{clip(rep.mod_name, 80)}**\n{rep.summary}"))
    lines = [f"{e('token')} **{T('Session token (decoy)')}:** {T(rep.token_line)}"]
    for x in rep.exfiltration[:3]:
        lines.append(f"{e('webhook')} {x}")
    if rep.hosts and not rep.exfiltration:
        lines.append(f"{e('network')} {T('Contacted')}: " + ", ".join(h.split(' ', 1)[-1].split('/', 1)[0] for h in rep.hosts[:3])
                     + (f" +{len(rep.hosts) - 3}" if len(rep.hosts) > 3 else ""))
    for x in rep.extra[:2]:
        lines.append(f"{e('eye')} {x}")
    c.add_item(discord.ui.TextDisplay("\n".join(lines)))
    if screen:
        # the mod controls what is drawn on the screen: for malicious/suspicious mods it is hidden behind a spoiler
        hide = rep.verdict in ("malicious", "suspicious")
        files.append(("screen.png", screen))
        c.add_item(discord.ui.MediaGallery(discord.MediaGalleryItem("attachment://screen.png",
                                                                    description=T("Game screen in the sandbox"),
                                                                    spoiler=hide)))
        if hide:
            c.add_item(discord.ui.TextDisplay(f"-# {T('Game screen hidden - click to show it (drawn by the mod)')}"))
    c.add_item(discord.ui.TextDisplay(f"{e('game')} {rep.game_line.splitlines()[0]}"))
    c.add_item(discord.ui.Separator(visible=False))
    note = f"{T('Isolated sandbox · no internet')} · {rep.seconds}s"
    if rep.cached_at:
        note = f"{T('Same file analysed')} {time.strftime('%Y-%m-%d', time.gmtime(rep.cached_at))} · {T('cached result')}"
    c.add_item(discord.ui.TextDisplay(f"-# {note} · {T(embeds.DISCLAIMER)}"))
    sha = str(d.get("sha256") or "")
    key = sha if re.fullmatch(r"[0-9a-f]{64}", sha) else key
    row = discord.ui.ActionRow()
    if key:
        row.add_item(DetailsButton("sbx", key, T("Details")))
        bot.details.save("sbx", key, sandbox_pages(rep, bot.user))
    link = embeds.public_report_url(sha)
    if link:
        row.add_item(discord.ui.Button(label=T("Public result page"), style=discord.ButtonStyle.link, url=link,
                                       emoji=partial("link")))
    if re.fullmatch(r"[0-9a-f]{64}", sha) and rep.verdict in ("malicious", "suspicious"):
        rb = ReportButton(sha)
        rb.item.label = T("Report")
        row.add_item(rb)
    if row.children:
        c.add_item(row)
    v = discord.ui.LayoutView(timeout=None)
    v.add_item(c)
    return v, files


def error_layout(title: str, text: str, lang: str = "en") -> discord.ui.LayoutView:
    T = _t(lang)
    c = discord.ui.Container(accent_colour=GREY)
    c.add_item(discord.ui.TextDisplay(f"### {e('warn')} {T(title)}\n{text}"))
    v = discord.ui.LayoutView(timeout=None)
    v.add_item(c)
    return v


# ------------------------------------------------------------------------------------------ friendly errors

def error_card(filename: str, reason: str, lang: str = "en", title: str = "Scan failed") -> discord.ui.LayoutView:
    return error_layout(title, f"**{clip(filename, 80)}**\n{i18n.tr(embeds.friendly(reason), lang)}", lang)
