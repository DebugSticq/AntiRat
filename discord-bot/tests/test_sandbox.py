"""Tests for the sandbox analysis, the service (cache, history, live), the worker protocol and the bot client.

Run from the discord-bot folder:  python -m unittest discover -s tests
No Docker needed: the container run itself is replaced by a fake.
"""
from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import hmac
import io
import json
import zipfile
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sandbox import orchestrator, staticscan, service, worker  # noqa: E402

CANARIES = {"session token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXRva2VuLXNhbmRib3gifQ.c2lnbmF0dXJlLXNhbXBsZQ",
            "Discord token": "fake-discord-token-for-tests-only-0123456789",
            "browser password": "Canary-0123456789abcdef0123", "launcher refresh token": "M.C123_BAY.abcdefghijklmnop",
            "wallet seed": "apple river stone cloud piano tiger laser ocean candle maple rocket violet 1a2b3c4d",
            "browser cookie": "C0FFEE0123456789ABCDEF0123456789ABCDEF0123456789",
            "credit card": "4987654321098765", "wallet private key": "ab" * 32,
            "seed phrase picture": "sbimg-0123456789abcdef01234567", "Steam login": "5737ea" + "1" * 34}


def chain(events: list[dict], key: bytes | None) -> str:
    """Writes events exactly like Observe.emitAt (time, sequence, chained HMAC)."""
    out, prev = [], ""
    for i, ev in enumerate(events):
        body = json.dumps({k: v for k, v in ev.items() if k != "t"}, separators=(",", ":"))
        core = body[:-1] + f',"t":{ev.get("t", i * 100)},"n":{i}'
        if key:
            h = hmac.new(key, (prev + core).encode(), hashlib.sha256).hexdigest()[:32]
            prev = h
            out.append(core + f',"h":"{h}"}}')
        else:
            out.append(core + "}")
    return "\n".join(out) + "\n"


def make_work(tmp: Path, events: list[dict], sink: list[dict], status: dict, key: bytes | None) -> Path:
    work = tmp / "work"
    (work / "out").mkdir(parents=True)
    (work / "log").mkdir()
    (work / "out" / "events.jsonl").write_text(chain(events, key))
    (work / "log" / "sinkhole.jsonl").write_text("\n".join(json.dumps(e) for e in sink) + "\n")
    (work / "out" / "status.json").write_text(json.dumps(status))
    return work


START = 1_800_000_000.0
STATUS_OK = {"started": True, "reachedTitle": True, "worldJoined": True, "titleAt": 40.0, "worldAt": 70.0,
             "bootSeconds": 40, "startedAt": START, "observeSeconds": 120, "phase": "done", "world": True}


class AnalysisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.key = os.urandom(32)

    def report(self, events, sink=(), status=STATUS_OK, key="default"):
        key = self.key if key == "default" else key
        events = [{"type": "start", "epoch": int(START * 1000), "signed": key is not None, "t": 0}] + list(events)
        work = make_work(Path(tempfile.mkdtemp(dir=self.tmp)), events, list(sink), status, key)
        self.last_work = work
        return orchestrator.build_report(Path("mod.jar"), work, CANARIES, 120, 130.0, log_key=key)

    def test_clean_run(self):
        r = self.report([{"type": "hb", "t": 5000}, {"type": "env", "what": "os.name", "by": "a.B.c", "t": 6000}])
        self.assertEqual(r["verdict"], "nothing")
        self.assertIn("in a world", r["summary"])
        self.assertTrue(r["observer"]["intact"])
        self.assertTrue(r["observer"]["signed"])

    def test_windows_stealer_attempts(self):
        r = self.report([
            {"type": "probe", "op": "exists", "path": "/home/player/win/AppData/Roaming\\discord\\Local Storage\\leveldb",
             "found": True, "by": "com.evil.Rat.run", "t": 80000},
            {"type": "exec", "cmd": "powershell.exe -w hidden -c x", "by": "com.evil.Rat.run", "t": 81000},
            {"type": "delay", "kind": "sleep", "ms": 600000, "by": "com.evil.Rat.run", "t": 75000}])
        self.assertEqual(r["verdict"], "malicious")
        self.assertIn("tried to start powershell.exe", r["summary"])
        self.assertEqual(r["probes"][0]["what"], "Discord token store")
        self.assertTrue(any("time bomb" in x for x in [r["summary"]]) or r["delays"])
        times = [e["t"] for e in r["timeline"]]
        self.assertEqual(times, sorted(times))

    def test_anti_analysis_score(self):
        weak = self.report([{"type": "check", "what": w, "by": "perf.Mod.init", "t": 9000}
                            for w in ("CPU cores", "memory size", "screen size")])
        self.assertEqual(weak["verdict"], "nothing")  # a performance mod asking for cores/RAM/screen is normal
        self.assertFalse(weak["antiAnalysis"]["evasive"])
        strong = self.report([{"type": "check", "what": w, "by": "com.evil.Rat.run", "t": 9000}
                              for w in ("MAC address", "container files", "mouse position", "CPU cores")])
        self.assertEqual(strong["verdict"], "suspicious")
        self.assertIn("VM/sandbox", strong["summary"])
        self.assertGreaterEqual(strong["antiAnalysis"]["score"], 6)

    def test_miner_and_network_patterns(self):
        login = b'{"id":1,"method":"login","params":{"agent":"XMRig/6.21.0"}}'
        sink = [{"type": "tcp", "port": 3333, "bodyLen": len(login), "body": base64.b64encode(login).decode(), "t": START + 90}]
        sink += [{"type": "http", "method": "GET", "host": "203.0.113.7", "path": "/cmd", "headers": {"user-agent": "Mozilla/5.0"},
                  "bodyLen": 0, "body": "", "tag": "", "t": START + 80 + 5 * i} for i in range(6)]
        r = self.report([{"type": "cpu", "thread": "hash-0", "seconds": 30, "load": 99, "by": "com.evil.M.run", "t": 100000}], sink)
        self.assertEqual(r["verdict"], "malicious")
        self.assertIn("mining pool", r["summary"])
        self.assertTrue(r["network"]["repeated"][0]["regular"])
        self.assertEqual(r["network"]["bareIps"], ["203.0.113.7"])
        self.assertTrue(any("web browser" in n for n in r["notes"]))

    def test_reflection_threads_and_spreading(self):
        events = [{"type": "reflect", "target": "net.minecraft.client.User#getAccessToken", "kind": "method", "by": "x.Y.z", "t": 9000},
                  {"type": "reflect", "target": "com.google.gson.Gson#toJson", "kind": "method", "by": "x.Y.z", "t": 9000},
                  {"type": "thread", "name": "Render thread", "by": "x.Y.z", "t": 9000},
                  {"type": "thread", "name": "my-worker", "by": "x.Y.z", "t": 9000}]
        r = self.report(events)
        self.assertEqual(r["verdict"], "suspicious")
        self.assertIn("reflection", r["summary"])
        self.assertIn("Render thread", r["summary"])
        self.assertNotIn("my-worker", r["summary"])
        work = self.last_work
        (work / "out" / "jars.json").write_text(json.dumps({"changed": [
            "/sb/game/C:\\Users\\Lea\\AppData\\Roaming\\PrismLauncher\\instances\\X\\minecraft\\mods\\a.jar"], "added": [], "removed": []}))
        r = orchestrator.build_report(Path("mod.jar"), work, CANARIES, 120, 130.0, log_key=self.key)
        self.assertEqual(r["verdict"], "malicious")
        self.assertIn("spreads", r["summary"])
        self.assertTrue(r["spread"]["infected"][0].startswith("C:\\Users\\Lea"))

    def test_live_viz(self):
        sink = [{"type": "http", "method": "POST", "host": "discord.com", "path": "/api/webhooks/1/x", "bodyLen": 900,
                 "tag": "webhook", "t": START + 12}, {"type": "http", "method": "GET", "host": "sessionserver.mojang.com",
                 "path": "/", "bodyLen": 0, "tag": "", "t": START + 3}, {"type": "tcp", "port": 3333, "bodyLen": 50, "t": START + 14}]
        self.report([{"type": "check", "what": "MAC address", "by": "a.B.c", "t": 9000},
                     {"type": "cpu", "thread": "w", "seconds": 30, "load": 99, "by": "a.B.c", "t": 20000}], sink)
        v = orchestrator.live_view(self.last_work)["viz"]
        self.assertEqual(v["stats"]["requests"], 3)
        self.assertEqual(v["stats"]["flagged"], 2)
        self.assertEqual(v["stats"]["bytesOut"], 950)
        self.assertEqual({b["t"]: (b["game"], b["flagged"]) for b in v["traffic"]}, {0: (1, 0), 10: (0, 2)})
        self.assertEqual(v["hosts"][0]["cat"], "flagged")
        lanes = {l["lane"]: l["ticks"] for l in v["lanes"]}
        self.assertEqual(lanes["Checks"][0]["lvl"], "warn")
        self.assertEqual(lanes["Alerts"][0]["lvl"], "bad")
        self.assertNotIn("body", json.dumps(v))  # metadata only

    def test_suspicious_probe_and_time_bomb(self):
        r = self.report([
            {"type": "probe", "op": "exists", "path": "/home/player/win/AppData/Roaming/.minecraft/launcher_accounts.json",
             "found": False, "by": "x.Y.z", "t": 80000},
            {"type": "delay", "kind": "schedule", "ms": 1_800_000, "by": "x.Y.z", "t": 75000}])
        self.assertEqual(r["verdict"], "suspicious")
        self.assertIn("looked for Minecraft launcher accounts", r["summary"])
        self.assertIn("30 min", r["summary"])

    def test_stage2_marker(self):
        r = self.report([{"type": "stage2", "class": "de.antirat.sbmarker.Stage2", "loader": "java.net.URLClassLoader", "t": 90000}])
        self.assertEqual(r["verdict"], "malicious")
        self.assertIn("ran code it downloaded", r["summary"])

    def test_encoded_exfiltration(self):
        loot = json.dumps({"t": CANARIES["Discord token"]}).encode()
        wrapped = base64.b64encode(gzip.compress(loot)).decode()
        xored = bytes(c ^ 0x5A for c in CANARIES["browser password"].encode())
        sink = [
            {"type": "http", "method": "POST", "host": "discord.com", "path": "/api/webhooks/1/x", "tag": "webhook",
             "body": base64.b64encode(json.dumps({"content": wrapped}).encode()).decode(), "bodyLen": 100, "t": START + 90},
            {"type": "http", "method": "POST", "host": "evil.example", "path": "/u", "tag": "",
             "body": base64.b64encode(b"x=" + xored).decode(), "bodyLen": 30, "t": START + 91},
            {"type": "http", "method": "GET", "host": "pastebin.com", "path": "/raw/" + CANARIES["session token"].encode().hex(),
             "tag": "paste", "body": "", "bodyLen": 0, "t": START + 92}]
        r = self.report([], sink)
        whats = {c["what"] for c in r["canariesSent"]}
        self.assertIn("Discord token", whats)
        self.assertIn("browser password", whats)
        self.assertTrue(r["token"]["sent"])
        self.assertEqual(r["verdict"], "malicious")
        self.assertTrue(any(e["t"] == 90.0 and e["kind"] == "theft" for e in r["timeline"]))

    def test_stolen_decoy_files(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox" / "runner"))
        import decoys
        cookies = decoys.chrome_cookies(CANARIES["browser cookie"])
        picture = decoys.png({"Description": CANARIES["seed phrase picture"]})
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("Cookies", cookies)
            z.writestr("seed.png", picture)
            z.writestr("wallet.txt", CANARIES["wallet private key"])
        sink = [{"type": "http", "method": "POST", "host": "transfer.sh", "path": "/loot.zip", "tag": "upload",
                 "body": base64.b64encode(buf.getvalue()).decode(), "bodyLen": len(buf.getvalue()), "t": START + 95}]
        r = self.report([
            {"type": "probe", "op": "list", "path": "/home/player/win/AppData/Local/Google/Chrome/User Data/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn",
             "found": True, "by": "x.Y.z", "t": 90000},
            {"type": "probe", "op": "exists", "path": "/sb/game/C:\\Program Files (x86)\\Steam\\config\\loginusers.vdf", "found": True, "by": "x.Y.z", "t": 90100}], sink)
        whats = {c["what"] for c in r["canariesSent"]}
        self.assertTrue({"browser cookie", "seed phrase picture", "wallet private key"} <= whats, whats)
        self.assertEqual({p["what"] for p in r["probes"]}, {"wallet extension", "Steam login"})
        self.assertEqual(r["verdict"], "malicious")

    def test_encrypted_windows_files_and_dpapi(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox" / "runner"))
        import decoys
        key = os.urandom(32)
        cookies = decoys.chrome_cookies(CANARIES["browser cookie"], key)
        self.assertNotIn(CANARIES["browser cookie"].encode(), cookies)  # only encrypted, like on Windows
        token = decoys.discord_encrypted(key, CANARIES["Discord token"])
        sink = [{"type": "http", "method": "POST", "host": "evil.example", "path": "/up", "tag": "",
                 "body": base64.b64encode(cookies + b"\n" + token.encode()).decode(), "bodyLen": 1, "t": START + 95}]
        events = [{"type": "start", "epoch": int(START * 1000), "signed": True, "t": 0},
                  {"type": "dpapi", "bytes": 300, "decoy": True, "by": "x.Y.z", "t": 90000}]
        work = make_work(self.tmp, events, sink, STATUS_OK, self.key)
        r = orchestrator.build_report(Path("mod.jar"), work, CANARIES, 120, 130.0, log_key=self.key, aes_key=key)
        whats = {c["what"] for c in r["canariesSent"]}
        self.assertIn("browser cookie", whats)
        self.assertIn("Discord token", whats)
        self.assertIn("decrypted Windows-protected browser/Discord keys (DPAPI)", r["summary"])
        state = json.loads(decoys.local_state(key))
        blob = base64.b64decode(state["os_crypt"]["encrypted_key"])
        self.assertTrue(blob.startswith(b"DPAPI"))
        self.assertEqual(blob[blob.index(b"ARSB") + 4:], key)

    def test_clipper_capabilities_and_websocket(self):
        planted = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        events = [{"type": "clipboard", "op": "write", "text": "bc1qattacker0000000000000000000000000000aa",
                   "planted": planted, "by": "x.Clipper.run", "t": 90000},
                  {"type": "clipboard", "op": "write", "text": "/tp 100 64 200", "planted": planted, "by": "y.Coords.copy", "t": 91000},
                  {"type": "capability", "what": "screenshot", "by": "x.Spy.grab", "t": 1000}]
        sink = [{"type": "http", "method": "WEBSOCKET", "host": "c2.example", "path": "/ws", "tag": "websocket",
                 "body": base64.b64encode(b"hello").decode(), "bodyLen": 5, "t": START + 92}]
        r = self.report(events, sink)
        self.assertEqual(r["verdict"], "malicious")
        self.assertIn("replaced a crypto address in the clipboard (clipper)", r["summary"])
        self.assertEqual([c["swap"] for c in r["clipboard"]], [True, False])
        self.tmp = Path(tempfile.mkdtemp())
        clean = self.report([{"type": "clipboard", "op": "write", "text": "/tp 100 64 200", "planted": planted, "by": "y.C.c", "t": 1},
                             {"type": "capability", "what": "screenshot", "by": "x.Spy.grab", "t": 1000}], sink)
        self.assertEqual(clean["verdict"], "suspicious")
        self.assertIn("screenshot", clean["summary"])
        self.assertIn("WebSocket", clean["summary"])

    def test_sinkhole_websocket_and_ip(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox" / "sinkhole"))
        import sinkhole
        payload, mask = b"stolen-token-123", b"\x01\x02\x03\x04"
        frame = bytes([0x81, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

        async def go():
            r = asyncio.StreamReader()
            r.feed_data(frame + bytes([0x88, 0x80]) + mask)
            r.feed_eof()
            return await sinkhole.read_ws_frames(r)
        self.assertIn(payload, asyncio.run(go()))
        status, ctype, body = sinkhole.fake_response("GET", "ip-api.com", "/json", "ip-lookup")
        geo = json.loads(body)
        self.assertFalse(geo["hosting"])
        self.assertEqual(geo["countryCode"], "DE")
        self.assertNotEqual(geo["query"], "203.0.113.7")

    def test_identity_is_random_and_plausible(self):
        a, b = orchestrator.make_identity(), orchestrator.make_identity()
        self.assertNotEqual(a["computer"], b["computer"])
        self.assertRegex(a["computer"], r"^DESKTOP-[A-Z0-9]{7}$")
        self.assertFalse(a["mac"].startswith("02:42"))
        self.assertTrue(a["ip"].startswith("84."))
        self.assertLessEqual(len(a["mcname"]), 16)
        self.assertTrue(orchestrator.CRYPTO_ADDR.fullmatch(a["clip"]))

    def test_tampered_log(self):
        events = [{"type": "start", "epoch": int(START * 1000), "signed": True, "t": 0},
                  {"type": "hb", "t": 5000}, {"type": "hb", "t": 10000}]
        work = make_work(self.tmp, events, [], STATUS_OK, self.key)
        p = work / "out" / "events.jsonl"
        lines = p.read_text().splitlines()
        lines[1] = lines[1].replace('"hb"', '"hB"')
        p.write_text("\n".join(lines) + "\n")
        r = orchestrator.build_report(Path("mod.jar"), work, CANARIES, 120, 130.0, log_key=self.key)
        self.assertTrue(r["observer"]["tampered"])
        self.assertEqual(r["verdict"], "malicious")

    def test_deleted_events_detected(self):
        events = [{"type": "start", "epoch": int(START * 1000), "signed": True, "t": 0},
                  {"type": "token", "method": "getAccessToken", "by": "a.B.c", "t": 100}, {"type": "hb", "t": 5000}]
        work = make_work(self.tmp, events, [], STATUS_OK, self.key)
        p = work / "out" / "events.jsonl"
        lines = p.read_text().splitlines()
        p.write_text(lines[0] + "\n" + lines[2] + "\n")
        res = orchestrator.verify_chain(p, self.key)
        self.assertFalse(res["ok"])

    def test_cut_last_line_is_not_tampering(self):
        events = [{"type": "start", "epoch": int(START * 1000), "signed": True, "t": 0}, {"type": "hb", "t": 5000}]
        work = make_work(self.tmp, events, [], STATUS_OK, self.key)
        p = work / "out" / "events.jsonl"
        p.write_text(p.read_text() + '{"type":"hb","t":10')
        self.assertTrue(orchestrator.verify_chain(p, self.key)["ok"])

    def test_live_view_masks_and_filters(self):
        events = [{"type": "start", "epoch": int(START * 1000), "signed": False, "t": 0},
                  {"type": "file", "op": "read", "path": "/sb/game/options.txt", "by": "", "t": 10},
                  {"type": "probe", "op": "exists", "path": "/home/player/win/AppData/Roaming\\discord", "found": True, "by": "x.Y", "t": 20}]
        sink = [{"type": "dns", "name": "sessionserver.mojang.com", "t": START + 1}, {"type": "dns", "name": "evil.example", "t": START + 2}]
        work = make_work(self.tmp, events, sink, dict(STATUS_OK, phase="world"), None)
        (work / "out" / "game.log").write_text("Setting user: Player\n--accessToken eyJabcdefghijklmnop.qrstuv\n")
        v = orchestrator.live_view(work)
        texts = [f["text"] for f in v["feed"]]
        self.assertTrue(any("evil.example" in t for t in texts))
        self.assertFalse(any("mojang" in t for t in texts))
        self.assertFalse(any("options.txt" in t for t in texts))
        self.assertNotIn("eyJabcdefghijklmnop", "\n".join(v["log"]))


class FakeRun:
    """Stands in for orchestrator.run_sandbox."""

    def __init__(self, verdict="nothing", block: threading.Event | None = None, extra=None, verdicts=None):
        self.calls = 0
        self.verdict = verdict
        self.block = block
        self.extra = extra or {}
        self.verdicts = list(verdicts or [])
        self.variants = []

    def __call__(self, jar, *, runtime, seconds, name, run_id, on_progress, clock_days=0, multiplayer=None, aot=True):
        self.calls += 1
        self.variants.append((clock_days, multiplayer, seconds))
        if self.verdicts:
            self.verdict = self.verdicts.pop(0)
        work = Path(tempfile.mkdtemp())
        (work / "out").mkdir()
        (work / "log").mkdir()
        (work / "out" / "status.json").write_text(json.dumps({"phase": "booting", "startedAt": time.time()}))
        on_progress("running", work)
        if self.block:
            self.block.wait(5)
        return {"file": name, "modName": "Test", "verdict": self.verdict, "summary": "ok", "seconds": 3,
                "engine": orchestrator.ENGINE, "minecraft": "26.3", "token": {"read": False, "readBy": [], "sent": []},
                **({"game": {"started": False}} if self.verdict == "failed" else {}), **self.extra}


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.svc = service.SandboxService(Path(tempfile.mkdtemp()), runtime="runc", max_seconds=60, parallel=2)

    def test_cache_and_history(self):
        fake = FakeRun()
        with mock.patch.object(orchestrator, "run_sandbox", fake):
            a = self.svc.run(b"PK-jar-1", "a.jar", requester={"user": "alice"})
            b = self.svc.run(b"PK-jar-1", "renamed.jar", requester={"user": "bob"})
            c = self.svc.run(b"PK-jar-1", "a.jar", fresh=True)
        self.assertEqual(fake.calls, 2)
        self.assertNotIn("cached", a)
        self.assertEqual(b["cached"]["runId"], a["runId"])
        self.assertEqual(b["file"], "renamed.jar")
        self.assertNotIn("cached", c)
        h = self.svc.history.list(q="bob")
        self.assertEqual(h["total"], 1)
        self.assertEqual(h["items"][0]["cached_from"], a["runId"])
        self.assertEqual(self.svc.history.get(a["runId"])["report"]["verdict"], "nothing")
        self.assertEqual(self.svc.stats()["cachedHits"], 1)

    def test_failed_runs_are_not_cached_and_forget(self):
        with mock.patch.object(orchestrator, "run_sandbox", FakeRun("failed")):
            self.svc.run(b"PK-2", "x.jar")
            r = self.svc.run(b"PK-2", "x.jar")
        self.assertNotIn("cached", r)
        fake = FakeRun()
        with mock.patch.object(orchestrator, "run_sandbox", fake):
            self.svc.run(b"PK-3", "y.jar")
            self.svc.forget(hashlib.sha256(b"PK-3").hexdigest())
            r = self.svc.run(b"PK-3", "y.jar")
        self.assertNotIn("cached", r)
        self.assertEqual(fake.calls, 2)

    def test_live_and_rerun(self):
        gate = threading.Event()
        fake = FakeRun(block=gate)
        with mock.patch.object(orchestrator, "run_sandbox", fake):
            t = threading.Thread(target=self.svc.run, args=(b"PK-live", "live.jar"), kwargs={"requester": {"user": "x"}})
            t.start()
            for _ in range(50):
                live = self.svc.live()
                if live["runs"] and live["runs"][0]["phase"] == "running":
                    break
                time.sleep(0.05)
            self.assertEqual(live["runs"][0]["file"], "live.jar")
            self.assertIn("live", live["runs"][0])
            self.assertNotIn("work", live["runs"][0])
            gate.set()
            t.join(5)
            self.assertEqual(self.svc.live()["runs"], [])
            first = self.svc.history.list()["items"][0]["id"]
            new_id = self.svc.rerun(first, {"user": "admin"})
            for _ in range(100):
                if self.svc.history.get(new_id):
                    break
                time.sleep(0.05)
        self.assertIsNotNone(self.svc.history.get(new_id))
        self.assertEqual(fake.calls, 2)


class WorkerProtocolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = "s" * 40
        os.environ["SANDBOX_SECRET"] = cls.secret
        os.environ["SANDBOX_ALLOW"] = "127.0.0.1/32"
        cls.svc = service.SandboxService(Path(tempfile.mkdtemp()), runtime="runc", max_seconds=60)
        cls.w = worker.Worker(cls.svc)
        from http.server import ThreadingHTTPServer
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), worker.make_handler(cls.w))
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.patch = mock.patch.object(orchestrator, "run_sandbox", FakeRun())
        cls.patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        cls.srv.shutdown()

    def req(self, method, target, body=b"", sign_target=None, ts=None, sig=None, nonce=None):
        ts = ts or str(int(time.time()))
        nonce = nonce or os.urandom(12).hex()
        sig = sig or worker.sign(self.secret, method, sign_target or target, ts, nonce, hashlib.sha256(body).hexdigest())
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{target}", data=body if method == "POST" else None,
                                   method=method, headers={"X-AntiRat-Time": ts, "X-AntiRat-Nonce": nonce, "X-AntiRat-Auth": sig})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as ex:
            return ex.code, json.loads(ex.read() or b"{}")

    def test_run_history_report(self):
        status, rep = self.req("POST", "/run?name=t.jar&seconds=60", b"PK\x03\x04test")
        self.assertEqual(status, 200)
        self.assertEqual(rep["file"], "t.jar")
        status, hist = self.req("GET", "/history?limit=5")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(hist["total"], 1)
        status, item = self.req("GET", f"/report?id={rep['runId']}")
        self.assertEqual(item["id"], rep["runId"])
        status, live = self.req("GET", "/live")
        self.assertEqual(status, 200)
        self.assertIn("runs", live)
        status, stats = self.req("GET", "/stats")
        self.assertEqual(status, 200)
        self.assertEqual(len(stats["days"]), 30)
        status, _ = self.req("GET", "/screen?run=nope")
        self.assertEqual(status, 404)
        status, hist = self.req("GET", "/history?limit=5&host=t.jar&since=1")
        self.assertEqual(status, 200)

    def test_signature_covers_query_and_replay(self):
        status, _ = self.req("GET", "/history?limit=5&q=x", sign_target="/history?limit=5")
        self.assertEqual(status, 401)
        ts, nonce = str(int(time.time())), "n" * 20
        sig = worker.sign(self.secret, "GET", "/live", ts, nonce, hashlib.sha256(b"").hexdigest())
        self.assertEqual(self.req("GET", "/live", ts=ts, sig=sig, nonce=nonce)[0], 200)
        self.assertEqual(self.req("GET", "/live", ts=ts, sig=sig, nonce=nonce)[0], 401)  # replay
        self.assertEqual(self.req("GET", "/live", ts=ts)[0], 200)  # same second, new nonce: fine
        old = str(int(time.time()) - 600)
        self.assertEqual(self.req("GET", "/live", ts=old)[0], 401)

    def test_bot_client_signs_like_the_worker(self):
        from antiratbot.sandbox import SandboxManager
        import aiohttp

        async def go():
            cfg = SimpleNamespace(sandbox_url=f"http://127.0.0.1:{self.port}", sandbox_secret=self.secret,
                                  sandbox_parallel=1, data_dir=Path(tempfile.mkdtemp()), sandbox_seconds=60,
                                  sandbox_enabled=True, sandbox_runtime="runc", sandbox_per_user_hour=3)
            bot = SimpleNamespace(cfg=cfg, http_session=aiohttp.ClientSession(), store=SimpleNamespace(incr=lambda *a, **k: 0))
            m = SandboxManager(bot)
            try:
                ok, why = await m.check()
                hist = await m.history_list(5, 0, "t ä&=", "")
                jar = cfg.data_dir / "x.jar"
                jar.write_bytes(b"PK\x03\x04bot")
                job = await m.submit(jar, 1, "weird name & ä.jar", requester={"user": "u&=?ä"})
                m.pending.remove(job)
                rep = await m._run(job)
                return ok, hist, rep
            finally:
                await bot.http_session.close()
        ok, hist, rep = asyncio.run(go())
        self.assertIn("total", hist)
        self.assertEqual(rep["file"], "weird name _ _.jar")
        self.assertTrue(rep["runId"])


if __name__ == "__main__":
    unittest.main()


def test_test_rats_have_expectations():
    rats = Path(__file__).resolve().parents[1] / "sandbox" / "test-rats"
    expected = json.loads((rats / "expected.json").read_text())
    mods = {p.stem for p in (rats / "src" / "mods").glob("*.java")}
    assert mods == set(expected)
    for mod, exp in expected.items():
        assert exp["verdict"] in ("malicious", "suspicious", "nothing"), mod
        src = (rats / "src" / "mods" / f"{mod}.java").read_text()
        # every address is built on HOST (*.invalid): a test mod can never reach a real server
        for m in re.finditer(r'"[a-z+]+://[^"]*"', src):
            assert src[m.end():].lstrip().startswith("+ HOST"), (mod, m.group())
    assert 'HOST = "antirat-test.invalid"' in (rats / "src" / "Base.java").read_text()


def test_testsuite_check():
    from sandbox import testsuite
    exp = {"verdict": "malicious", "summary": ["clipper"], "nonempty": ["clipboard"]}
    assert testsuite.check("clipper", {"verdict": "malicious", "summary": "The mod ... (clipper).", "clipboard": [1]}, exp) == []
    bad = testsuite.check("clipper", {"verdict": "nothing", "summary": "", "clipboard": []}, exp)
    assert len(bad) == 3


class RunFlowTest(unittest.TestCase):
    def setUp(self):
        self.svc = service.SandboxService(Path(tempfile.mkdtemp()), parallel=1)
        self._orig = orchestrator.run_sandbox

    def tearDown(self):
        orchestrator.run_sandbox = self._orig

    def jar(self, name="rat"):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("fabric.mod.json", json.dumps({"id": name}))
            z.writestr(f"a/{name}/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x01")
        return b.getvalue()

    def test_retry_after_boot_failure(self):
        fake = orchestrator.run_sandbox = FakeRun(verdicts=["failed", "nothing"])
        r = self.svc.run(self.jar(), "m.jar", fresh=True)
        self.assertEqual((fake.calls, r["verdict"]), (2, "nothing"))
        self.assertEqual(r["retried"]["verdict"], "failed")

    def test_no_retry_for_the_mods_own_problem(self):
        fake = orchestrator.run_sandbox = FakeRun(verdict="failed", extra={"summary": "Fabric could not load the mod (x)"})
        self.svc.run(self.jar(), "m.jar", fresh=True)
        self.assertEqual(fake.calls, 1)

    def test_second_run_when_the_mod_hides(self):
        fake = orchestrator.run_sandbox = FakeRun(verdicts=["nothing", "malicious"],
                                                  extra={"antiAnalysis": {"evasive": True}, "summary": "s"})
        r = self.svc.run(self.jar(), "m.jar", fresh=True)
        self.assertEqual(fake.calls, 2)
        self.assertEqual(fake.variants[1][:2], (35, True))
        self.assertEqual(r["verdict"], "malicious")
        self.assertEqual(r["firstRun"]["verdict"], "nothing")
        plain = orchestrator.run_sandbox = FakeRun(verdict="nothing")
        self.svc.run(self.jar("other"), "o.jar", fresh=True)
        self.assertEqual(plain.calls, 1)  # nothing suspicious about it: one run only

    def test_family_match(self):
        orchestrator.run_sandbox = FakeRun(verdict="malicious")
        feats = [f"{i:010x}" for i in range(100)]
        orig_fp = staticscan.fingerprint
        try:
            staticscan.fingerprint = lambda jar: feats
            self.svc.run(self.jar("a"), "rat-v1.jar", fresh=True)
            staticscan.fingerprint = lambda jar: feats[:90] + [f"x{i:09x}" for i in range(5)]
            orchestrator.run_sandbox = FakeRun(verdict="nothing")
            r = self.svc.run(self.jar("b"), "renamed.jar", fresh=True)
        finally:
            staticscan.fingerprint = orig_fp
        self.assertEqual(r["family"]["file"], "rat-v1.jar")
        self.assertGreaterEqual(r["family"]["similarity"], 0.8)
        self.assertEqual(r["verdict"], "suspicious")
        self.assertIn("shares", r["summary"])


class DashboardDataTest(unittest.TestCase):
    def test_stats_filters_and_screen(self):
        svc = service.SandboxService(Path(tempfile.mkdtemp()))
        now = time.time()
        bad = {"verdict": "malicious", "summary": "The mod sent the fake Discord token to evil.example.",
               "reasons": [{"text": "sent the fake Discord token to evil.example", "level": "bad", "points": 10}],
               "http": [{"host": "evil.example", "path": "/api/webhooks/123/abc", "method": "POST"}],
               "game": {"titleAt": 50}}
        svc.history.add("a", "1" * 64, bad, {}, now - 86400 * 2, now - 86400 * 2 + 100)
        svc.history.add("b", "2" * 64, {"verdict": "nothing", "summary": "No token theft", "game": {"titleAt": 40}}, {}, now - 60, now)
        svc.history.add("c", "2" * 64, {"verdict": "failed", "summary": "did not start"}, {}, now - 30, now)
        d = svc.dashboard(30)
        self.assertEqual(len(d["days"]), 30)
        self.assertEqual(d["days"][-1]["runs"], 2)
        self.assertEqual(d["days"][-1]["failedRate"], 0.5)
        self.assertEqual(json.loads(json.dumps(d["top"]["hosts"])), [["evil.example", 1]])
        self.assertEqual(json.loads(json.dumps(d["top"]["webhooks"])), [["evil.example/api/webhooks/123", 1]])
        self.assertIn(("Discord token theft", 1), d["top"]["techniques"])
        self.assertEqual(d["top"]["files"][0]["count"], 2)
        self.assertIn("load", d["health"])
        self.assertEqual(svc.history.list(host="evil.example")["total"], 1)
        self.assertEqual(svc.history.list(tech="Discord token")["total"], 1)
        self.assertEqual(svc.history.list(since=now - 3600)["total"], 2)
        self.assertEqual(svc.history.list(until=now - 3600)["total"], 1)
        # screen: only for a running run, only real PNGs
        work = Path(tempfile.mkdtemp())
        (work / "out").mkdir()
        (work / "out" / "screen.png").write_bytes(b"\x89PNG\r\n\x1a\nxx")
        svc.live_runs["r"] = {"id": "r", "phase": "running", "work": str(work), "queuedAt": now}
        self.assertTrue(svc.screen("r").startswith(b"\x89PNG"))
        self.assertIsNone(svc.screen("other"))
        (work / "out" / "screen.png").write_bytes(b"<html>")
        self.assertIsNone(svc.screen("r"))

    def test_xwd_to_png(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sandbox" / "runner"))
        import struct
        import zlib
        import launch
        w, hgt = 64, 48
        header = struct.pack(">25I", 100, 7, 2, 24, w, hgt, 0, 0, 32, 0, 32, 32, w * 4, 4, 0xFF0000, 0xFF00, 0xFF, 8, 256, 0,
                             w, hgt, 0, 0, 0)
        px = bytearray(w * hgt * 4)
        for y in range(10, 30):
            for x in range(20, 40):
                px[(y * w + x) * 4:(y * w + x) * 4 + 4] = bytes((0x30, 0x20, 0xC0, 0))  # little-endian BGRX: r=0xC0
        png = launch.xwd_to_png(header + bytes(px))
        self.assertTrue(png.startswith(b"\x89PNG"))
        iw, ih = struct.unpack(">II", png[16:24])
        self.assertTrue(20 <= iw <= 40 and 20 <= ih <= 40)  # cropped to the drawn area (+ margin)
        raw = zlib.decompress(png[png.index(b"IDAT") + 4:png.index(b"IEND") - 8])
        self.assertIn(bytes((0xC0, 0x20, 0x30)), raw)

    def test_live_viz_baits_threads_files(self):
        tmp = Path(tempfile.mkdtemp())
        events = [{"type": "start", "epoch": int(START * 1000), "t": 0},
                  {"type": "probe", "op": "exists", "path": "/sb/game/C:\\Users\\A\\AppData\\Roaming\\discord\\Local Storage\\leveldb",
                   "found": True, "by": "x.Y.z", "t": 9000},
                  {"type": "thread", "name": "Render thread", "by": "x.Y.z", "t": 9500},
                  {"type": "tload", "thread": "Render thread", "load": 80, "by": "x.Y.z", "t": 20000}]
        body = base64.b64encode(CANARIES["Discord token"].encode()).decode()
        sink = [{"type": "http", "method": "POST", "host": "evil.example", "path": "/x", "bodyLen": 40, "body": body, "tag": "", "t": START + 12}]
        work = make_work(tmp, events, sink, STATUS_OK, None)
        (work / "canaries.json").write_text(json.dumps(CANARIES))
        v = orchestrator.live_view(work)["viz"]
        baits = {b["name"]: b for b in v["baits"]}
        self.assertEqual(baits["Discord token"]["state"], "sent")
        self.assertEqual(baits["Discord token"]["to"], ["evil.example"])
        self.assertEqual(baits["Steam login"]["state"], "untouched")
        self.assertEqual(v["threads"][0]["load"], [[20.0, 80]])
        self.assertTrue(v["threads"][0]["mimic"])
        self.assertTrue(v["files"][0]["name"].startswith("C:\\Users\\A"))
        dump = json.dumps(v)
        self.assertNotIn(CANARIES["Discord token"], dump)  # decoy values never leave the host
        self.assertNotIn(body, dump)


class StaticScanTest(unittest.TestCase):
    def jar(self, files: dict[str, bytes]) -> Path:
        import zipfile
        path = Path(tempfile.mkdtemp()) / "m.jar"
        with zipfile.ZipFile(path, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        return path

    def test_camouflage_and_hidden_content(self):
        from sandbox import staticscan
        cls = b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x02\x01\x00\x15stratum+tcp://pool.x:1"
        pe = b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little") + b"PE\x00\x00" + b"\x00" * 200
        r = staticscan.scan(self.jar({"fabric.mod.json": b'{"id": "evil"}', "net/fabric/impl/peekWyxzrl.class": cls,
                                      "net/fabric/impl/kDmnjxe.class": cls, "net/fabric/impl/qzxtrbnk.class": cls,
                                      "net/fabric/impl/Loader.class": cls, "net/fabric/impl/con.class": cls,
                                      "assets/logo.png": pe, "natives/libfoo.so": b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x03" + b"\x00" * 100}))
        sus, notes = staticscan.findings(r)
        self.assertEqual(r["mimicry"][0]["imitates"], "net.fabricmc")
        self.assertIn("stratum+tcp://", r["minerStrings"])
        self.assertTrue(any("hidden program: logo.png" in x for x in sus))
        self.assertTrue(any("native libraries (libfoo.so)" in n for n in notes))
        self.assertTrue(any("randomly generated" in n for n in notes))
        self.assertEqual(r["oddNames"][0]["why"], "Windows reserved name")

    def test_normal_mod_is_clean(self):
        from sandbox import staticscan
        cls = b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x02\x01\x00\x05hello"
        r = staticscan.scan(self.jar({"fabric.mod.json": b'{"id": "minimap"}', "com/example/minimap/MinimapMod.class": cls,
                                      "com/example/minimap/HttpConfigScreen.class": cls, "com/example/minimap/mixin/GuiMixin.class": cls,
                                      "com/google/gson/Gson.class": cls, "com/example/minimap/WaypointStore.class": cls}))
        self.assertEqual(staticscan.findings(r), ([], []))


class OpsAndExtrasTest(unittest.TestCase):
    def test_mod_loader(self):
        d = Path(tempfile.mkdtemp())
        for name, meta, want in (("f.jar", "fabric.mod.json", "fabric"), ("n.jar", "META-INF/neoforge.mods.toml", "neoforge"),
                                 ("o.jar", "META-INF/mods.toml", "forge"), ("x.jar", "readme.txt", "unknown")):
            with zipfile.ZipFile(d / name, "w") as z:
                z.writestr(meta, "{}")
            self.assertEqual(orchestrator.mod_loader(d / name), want)

    def test_neoforge_is_not_run(self):
        d = Path(tempfile.mkdtemp())
        with zipfile.ZipFile(d / "n.jar", "w") as z:
            z.writestr("META-INF/neoforge.mods.toml", "modLoader='javafml'")
        with mock.patch.object(orchestrator, "_docker", side_effect=AssertionError("docker must not be used")):
            rep = orchestrator.run_sandbox(d / "n.jar")
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["game"]["unsupportedLoader"], "NeoForge")
        self.assertFalse(service.boot_failure(rep))  # no pointless retry

    def test_backup_keeps_seven(self):
        from sandbox import maintenance
        state = Path(tempfile.mkdtemp())
        with sqlite3.connect(str(state / "history.db")) as db:
            db.execute("create table t (x)")
            db.execute("insert into t values (1)")
        (state / "backups").mkdir()
        for i in range(9):
            (state / "backups" / f"history-2020010{i}.db").write_text("old")
        with mock.patch.dict(os.environ, {"SANDBOX_STATE_DIR": str(state)}):
            res = maintenance.backup()
            maintenance.save("backup", res)
        self.assertTrue(res["ok"])
        files = sorted(p.name for p in (state / "backups").glob("history-*.db"))
        self.assertEqual(len(files), 7)
        self.assertIn(res["file"], files)
        with sqlite3.connect(str(state / "backups" / res["file"])) as db:
            self.assertEqual(db.execute("select x from t").fetchone()[0], 1)
        self.assertTrue(json.loads((state / "maintenance.json").read_text())["backup"]["ok"])

    def test_alarm_rules(self):
        from antiratbot.cogs.status import Status
        st = {"testsuite": {"time": time.time(), "total": 3, "passed": 2,
                            "results": [{"mod": "clipper", "ok": False, "problems": ["verdict nothing"]}]},
              "ops": {"egress": {"ok": False, "open": ["internet (1.1.1.1:443)"]}, "backup": {"ok": True},
                      "mc-check": {"ok": True, "new": "26.4", "built": ["26.3"], "note": "build it"}},
              "health": {"disk": {"total": 100, "used": 95}}}
        keys = Status.ops_problems(SimpleNamespace(), st)
        self.assertTrue(any(k.startswith("suite:") for k in keys))
        self.assertIn("egress-open", keys)
        self.assertIn("ops:egress", keys)
        self.assertIn("mc:26.4", keys)
        self.assertIn("disk", keys)
        self.assertEqual(Status.ops_problems(SimpleNamespace(), {"health": {"disk": {"total": 100, "used": 10}}}), {})

    def test_extra_lines_and_german(self):
        import discord
        from antiratbot import embeds, i18n
        from antiratbot.sandbox import SandboxReport
        rep = SandboxReport.from_json({
            "verdict": "suspicious", "summary": "x", "sha256": "ab" * 32,
            "official": {"source": "Modrinth", "exact": False, "project": "Sodium", "version": "1.0",
                         "url": "https://modrinth.com/mod/sodium", "diff": {"counts": {"added": 2, "changed": 1}}},
            "family": {"similarity": 0.91, "file": "evil.jar", "verdict": "malicious"},
            "decoded": [{"hidden": True, "host": "discord.com", "value": "https://discord.com/api/webhooks/1/SECRET"}],
            "secondRun": {"verdict": "nothing", "variant": "clock +35 days"}, "game": {"runner": {"stoppedEarly": True}}})
        text = "\n".join(rep.extra)
        self.assertIn("Differs from official", text)
        self.assertIn("91%", text)
        self.assertNotIn("SECRET", text)
        self.assertIn("Stopped early", text)
        with mock.patch.dict(os.environ, {"DASHBOARD_URL": "https://dash.example", "DASHBOARD_PUBLIC_REPORTS": "1"}):
            em = embeds.sandbox_embed(rep, None)
        self.assertEqual(em.url, "https://dash.example/r/" + "ab" * 32)
        i18n.localize(em, "de")
        self.assertIn("Verdächtiges Verhalten", em.title)
        self.assertTrue(any("Zusatzprüfungen" in f.name for f in em.fields))
        self.assertIsInstance(em, discord.Embed)


class FabricApiTest(unittest.TestCase):
    """A mod that needs a newer Fabric API than the image has gets one for its run (not a second copy)."""

    def _jar(self, depends):
        d = Path(tempfile.mkdtemp())
        with zipfile.ZipFile(d / "m.jar", "w") as z:
            z.writestr("fabric.mod.json", json.dumps({"id": "m", "depends": depends}))
        return d / "m.jar"

    def test_constraint_detection(self):
        self.assertTrue(orchestrator.wants_newer_fabric_api(self._jar({"fabric-api": ">=0.168.0+26.3"})))
        self.assertFalse(orchestrator.wants_newer_fabric_api(self._jar({"fabric-api": "*"})))
        self.assertFalse(orchestrator.wants_newer_fabric_api(self._jar({"minecraft": "26.3"})))

    def test_picks_matching_version(self):
        data = b"fabric api bytes"
        versions = [{"version_number": "0.169.1+26.3", "files": [{"primary": True, "url": "https://cdn/x169.jar",
                     "filename": "fabric-api-0.169.1+26.3.jar", "size": len(data),
                     "hashes": {"sha512": hashlib.sha512(data).hexdigest()}}]},
                    {"version_number": "0.167.0+26.3", "files": [{"primary": True, "url": "https://cdn/x167.jar",
                     "filename": "fabric-api-0.167.0+26.3.jar", "size": 1, "hashes": {"sha512": "0"}}]}]

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_open(req, timeout=0):
            url = req.full_url if hasattr(req, "full_url") else req
            return Resp(json.dumps(versions).encode() if "api.modrinth.com" in url else data)

        dest = Path(tempfile.mkdtemp())
        with mock.patch.object(orchestrator.urllib.request, "urlopen", side_effect=fake_open):
            p = orchestrator.fetch_fabric_api(self._jar({"fabric-api": ">=0.168.0+26.3"}), dest, "26.3")
            self.assertEqual(p.name, "fabric-api-0.169.1_26.3.jar")
            self.assertEqual(p.read_bytes(), data)
            # nothing satisfies the constraint: no download at all (the image's copy stays)
            self.assertIsNone(orchestrator.fetch_fabric_api(self._jar({"fabric-api": ">=0.200.0"}), dest, "26.3"))


class EndpointsAndBodiesTest(unittest.TestCase):
    def test_endpoint_map(self):
        h = service.History(Path(tempfile.mkdtemp()) / "h.db")
        rep = {"verdict": "malicious", "file": "a.jar",
               "http": [{"host": "api.evil.example", "method": "POST", "path": "/gate.php?id=1", "tag": ""},
                        {"host": "discord.com", "method": "POST", "path": "/api/webhooks/123/SECRET", "tag": "webhook"}],
               "decoded": [{"value": "https://evil.example/panel/upload", "kind": "url"}]}
        h.add("r1", "a" * 64, rep, {}, time.time(), time.time())
        d = h.endpoints("evil.example")
        paths = {(p["host"], p["path"]) for p in d["paths"]}
        self.assertIn(("api.evil.example", "/gate.php"), paths)
        self.assertIn(("evil.example", "/panel/upload"), paths)
        d2 = h.endpoints("discord.com")
        self.assertEqual(d2["paths"][0]["path"], "/api/webhooks/123/…")   # token masked

    def test_body_view(self):
        v = orchestrator.body_view(b'{"t":"' + base64.b64encode(b"hidden session token value") + b'"}')
        self.assertIn('"t"', v["body"])
        self.assertIn("hidden session token value", v["layers"][0])
        self.assertEqual(orchestrator.body_view(b"\x89PNG\r\n\x1a\n" + bytes(50))["binary"], "PNG picture")
        self.assertEqual(orchestrator.body_view(b""), {})
