"""Result cards, panels, translations and pictures (no Discord connection needed)."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from antiratbot import cards, embeds, i18n, panels, results  # noqa: E402
from antiratbot.antirat import Finding, ScanResult  # noqa: E402
from antiratbot.sandbox import SandboxReport  # noqa: E402
from antiratbot.theme import emoji_bar  # noqa: E402


def texts(view) -> list[str]:
    out: list[str] = []

    def walk(c):
        if isinstance(c, dict):
            if c.get("type") == 10:
                out.append(c["content"])
            if c.get("type") == 2:
                out.append("[button] " + str(c.get("label") or c.get("url")))
            for v in c.values():
                walk(v)
        elif isinstance(c, list):
            for x in c:
                walk(x)
    walk(view.to_components())
    return out


def scan_result(**kw) -> ScanResult:
    base = dict(file="evil.jar", mod_id="evil", name="FreeSkyblockMoney", version="2.1", loader="fabric",
                minecraft="26.3", depends=[], score=14, suspicious=True, blocklisted=False, sha1="a" * 40,
                sha256="ab" * 32, modrinth="not_found", modrinth_version="", error="",
                webhooks=["https://discord.com/api/webhooks/1/SECRETTOKEN"],
                findings=[Finding(f"Rule number {i} matched (+{i}, in a/b/C{i}.class)", i) for i in range(1, 30)],
                antirat_version="1.5.0", rules=42, threshold=10)
    base.update(kw)
    return ScanResult(**base)


def fake_bot():
    return SimpleNamespace(details=results.DetailsStore(Path(tempfile.mkdtemp())), user=None,
                           cfg=SimpleNamespace(sandbox_enabled=True, max_jar_mb=25),
                           store=SimpleNamespace(get=lambda *a, default=None: default))


class ResultCardTest(unittest.TestCase):
    def test_scan_card(self):
        bot = fake_bot()
        view, atts = results.scan_layout(bot, scan_result(), None, sandbox=True, community="https://discord.gg/x")
        t = "\n".join(texts(view))
        self.assertIn("Suspicious", t)
        self.assertIn("more under Details", t)       # only the top findings on the card
        self.assertNotIn("SECRETTOKEN", t)
        self.assertIn("[button] Details", t)
        self.assertIn("[button] Run in sandbox", t)
        self.assertLess(len(json.dumps(view.to_components())), 6000)
        if cards.available():
            self.assertEqual(atts[0][0], "result.png")
            self.assertTrue(atts[0][1].startswith(b"\x89PNG"))
        pages = bot.details.load("scan", "ab" * 32)
        self.assertGreaterEqual(len(pages), 3)        # full embed + paged findings + webhooks
        self.assertNotIn("SECRETTOKEN", json.dumps([p.to_dict() for p in pages]))

    def test_german_and_single_pass(self):
        view, _ = results.scan_layout(fake_bot(), scan_result(), None, lang="de")
        t = "\n".join(texts(view))
        self.assertIn("Verdächtig", t)
        self.assertIn("Nicht auf der Blockliste", t)
        self.assertNotIn("Blocklistee", t)
        self.assertEqual(i18n.tr("Not listed", "de"), "Nicht gelistet")
        self.assertEqual(i18n.word("hosts", "de"), "Hosts")
        self.assertEqual(i18n.tr("localhost scripts", "de"), "localhost scripts")  # short labels never leak into text

    def test_sandbox_card_and_status(self):
        bot = fake_bot()
        d = {"verdict": "malicious", "summary": "sent the decoy token", "file": "x.jar", "modName": "X", "sha256": "cd" * 32,
             "token": {"sent": [{"host": "evil.example", "path": "/a"}], "read": True},
             "http": [{"host": f"h{i}.example", "path": "/p"} for i in range(12)],
             "game": {"started": True, "worldJoined": True, "observedSeconds": 120}}
        view, atts = results.sandbox_layout(bot, SandboxReport.from_json(d), screen=b"\x89PNGfake", key="job1")
        t = "\n".join(texts(view))
        self.assertIn("Malicious behaviour observed", t)
        self.assertIn("[button] Report", t)
        self.assertIn("screen.png", [a[0] for a in atts])
        self.assertGreaterEqual(len(bot.details.load("sbx", "cd" * 32)), 2)  # hosts did not fit on page 1
        st = results.sandbox_status_layout("x.jar", 2, 0.5, "60 s / 120 s", lang="de")
        self.assertIn("In der Welt", "\n".join(texts(st)))
        # malicious: the game screen (drawn by the mod) is hidden behind a spoiler
        payload = json.dumps(view.to_components())
        self.assertIn('"spoiler": true', payload)
        self.assertIn("click to show", t)
        clean = dict(d, verdict="nothing", token={"sent": [], "read": False}, http=[])
        view2, _ = results.sandbox_layout(bot, SandboxReport.from_json(clean), screen=b"\x89PNGfake", key="job2")
        self.assertNotIn('"spoiler": true', json.dumps(view2.to_components()))

    def test_status_eta_and_animation(self):
        self.assertEqual(results.fmt_eta(120, "en", now=1000), "ready <t:1120:R>")
        self.assertEqual(results.fmt_eta(300, "de", now=1000), "fertig <t:1300:R>")
        self.assertEqual(results.fmt_eta(20, "de"), "gleich fertig")
        st = results.sandbox_status_layout("x.jar", 1, 0.1, eta=600, animated=True)
        payload = json.dumps(st.to_components())
        self.assertIn("attachment://running.gif", payload)
        self.assertRegex(payload, r"<t:\d+:R>")
        queued = json.dumps(results.sandbox_status_layout("x.jar", 0, 0.0, animated=True).to_components())
        self.assertNotIn("running.gif", queued)  # waiting in the queue: no animation
        gif = results.running_files()
        if gif:
            self.assertEqual(gif[0][0], "running.gif")
            self.assertTrue(gif[0][1].startswith(b"GIF89a"))

    def test_stage_of(self):
        self.assertEqual(results.stage_of(None)[0], 0)
        self.assertEqual(results.stage_of({"phase": "queued"})[0], 0)
        self.assertEqual(results.stage_of({"phase": "running", "live": {"game": {"elapsed": 30}}})[0], 1)
        stage, prog, detail = results.stage_of({"phase": "running", "seconds": 100,
                                                "live": {"game": {"worldJoined": True, "worldAt": 40, "elapsed": 90}}})
        self.assertEqual((stage, detail), (2, "50 s / 100 s"))
        self.assertAlmostEqual(prog, 0.65)
        self.assertEqual(results.stage_of({"phase": "analysing"})[0], 3)

    def test_friendly_errors(self):
        self.assertIn("direct download link", embeds.friendly("Download failed (HTTP 404)."))
        self.assertIn("smaller file", embeds.friendly("File too large (30 MB, limit 25 MB)."))
        self.assertIn("Try again", embeds.friendly("weird"))

    def test_emoji_bar(self):
        self.assertEqual(emoji_bar(0, 10, "g", 5).count("⬛"), 5)
        self.assertEqual(emoji_bar(0.1, 10, "r", 5).count("🟥"), 1)  # something found -> at least one segment
        self.assertEqual(emoji_bar(10, 10, "y", 5).count("🟨"), 5)

    def test_info_panel(self):
        bot = fake_bot()
        bot.user = SimpleNamespace(display_avatar=SimpleNamespace(url="https://cdn.discordapp.com/a.png"))
        t = "\n".join(texts(panels.info_panel(bot, None)))
        for label in ("Check a mod", "How does it work?", "Report a rat", "I got ratted"):
            self.assertIn("[button] " + label, t)


@unittest.skipUnless(cards.available(), "Pillow not installed")
class PictureTest(unittest.TestCase):
    def test_mod_icon(self):
        from PIL import Image
        png = io.BytesIO()
        Image.new("RGBA", (16, 16), (255, 0, 0, 255)).save(png, "PNG")
        d = Path(tempfile.mkdtemp())
        with zipfile.ZipFile(d / "m.jar", "w") as z:
            z.writestr("fabric.mod.json", json.dumps({"id": "m", "icon": {"16": "assets/m/i16.png", "64": "assets/m/icon.png"}}))
            z.writestr("assets/m/icon.png", png.getvalue())
        self.assertTrue(cards.mod_icon(d / "m.jar").startswith(b"\x89PNG"))
        with zipfile.ZipFile(d / "n.jar", "w") as z:
            z.writestr("fabric.mod.json", json.dumps({"id": "n", "icon": "../../etc/passwd"}))
        self.assertIsNone(cards.mod_icon(d / "n.jar"))
        with zipfile.ZipFile(d / "o.jar", "w") as z:
            z.writestr("META-INF/neoforge.mods.toml", 'logoFile="logo.png"')
            z.writestr("logo.png", png.getvalue())
        self.assertIsNotNone(cards.mod_icon(d / "o.jar"))

    def test_cards(self):
        t0 = time.time()
        png = cards.result_card(kind="Scan", title="Ünïcödé 名前 mod", subtitle="v1", verdict="Clean", colour=0x43B560,
                                score=0, cap=30, score_text="0 pts")
        self.assertTrue(png.startswith(b"\x89PNG"))
        self.assertLess(time.time() - t0, 2)
        self.assertTrue(cards.banner().startswith(b"\x89PNG"))


class DigestTest(unittest.TestCase):
    def test_digest(self):
        from antiratbot.cogs.extras import Extras
        now = time.time()
        items = [{"t": now - 3600, "guildId": "1", "verdict": "suspicious", "name": "Evil", "source": "upload"},
                 {"t": now - 7200, "guildId": "1", "verdict": "clean", "name": "Sodium", "source": "/scan"},
                 {"t": now - 8 * 86400, "guildId": "1", "verdict": "clean", "name": "Old", "source": "upload"},
                 {"t": now - 3600, "guildId": "2", "verdict": "rat", "name": "Other server", "source": "upload"}]
        fake = SimpleNamespace(bot=SimpleNamespace(scanlog=SimpleNamespace(_all=lambda: items)))
        em = Extras.digest_embed(fake, SimpleNamespace(id=1, name="Test"), now)
        text = json.dumps(em.to_dict())
        self.assertIn("Evil", text)
        self.assertNotIn("Other server", text)
        self.assertIsNone(Extras.digest_embed(fake, SimpleNamespace(id=3, name="Empty"), now))


if __name__ == "__main__":
    unittest.main()
