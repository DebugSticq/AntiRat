"""Speed features: scanner daemon, queue priority/ETA, same-code reuse, dependency cache, automatic parallelism."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sandbox"))

from antiratbot.antirat import AntiRatScanner  # noqa: E402
from antiratbot.sandbox import Job, SandboxManager  # noqa: E402
from sandbox import orchestrator, service  # noqa: E402

RESULT = {"antirat": "9.9", "rules": 7, "threshold": 10, "results": [{"file": "x.jar", "modId": "x", "name": "X",
          "score": 3, "sha256": "ab" * 32, "sha1": "a" * 40, "findings": []}]}

# A stand-in for "java -jar antirat.jar --serve": speaks the line protocol, counts how often it was started.
FAKE_JAVA = r'''#!/usr/bin/env python3
import sys, json, os
counter = os.environ.get("HOME", ".") + "/starts"
open(counter, "a").write("x")
args = sys.argv[1:]
if "--serve" not in args:
    # one-shot mode
    if "--json-blocklist" in args:
        print(json.dumps({"rules": 7, "entries": [{"hash": "cd" * 32, "note": "bad"}]}))
    else:
        print(json.dumps(RESULT))
    sys.exit(0)
if os.path.exists(os.environ.get("HOME", ".") + "/no-serve"):
    print("AntiRat old version"); sys.exit(0)
print("ready\t9.9", flush=True)
for line in sys.stdin:
    p = line.rstrip("\n").split("\t", 3)
    if p[0] == "quit": break
    if p[0] == "ping": print(p[1] + "\tpong", flush=True)
    elif p[0] == "scan": print(p[1] + "\t" + json.dumps(RESULT), flush=True)
    elif p[0] == "blocklist": print(p[1] + "\t" + json.dumps({"rules": 7, "entries": [{"hash": "cd" * 32, "note": "bad"}]}), flush=True)
'''.replace("RESULT", json.dumps(RESULT))


class ScannerDaemonTest(unittest.IsolatedAsyncioTestCase):
    def make(self, serve=True):
        d = Path(tempfile.mkdtemp())
        (d / "antirat.jar").write_bytes(b"jar")
        java = d / "java"
        java.write_text(FAKE_JAVA)
        java.chmod(java.stat().st_mode | stat.S_IEXEC)
        sc = AntiRatScanner(d, "x/y")
        sc.java = str(java)
        jar = d / "mod.jar"
        jar.write_bytes(b"x" * 100)
        return sc, d, jar

    async def test_daemon_is_reused(self):
        sc, d, jar = self.make()
        for _ in range(5):
            r = await sc.scan(jar, modrinth=False)
            self.assertEqual(r.name, "X")
        self.assertEqual(sc.stats["daemon"], 5)
        self.assertEqual(len((d / "starts").read_text()), 1)   # one JVM for five scans
        self.assertIn("cd" * 32, await sc.blocklist())
        await sc.close()

    async def test_old_jar_falls_back(self):
        sc, d, jar = self.make()
        (d / "no-serve").write_text("old scanner jar")
        r = await sc.scan(jar, modrinth=False)
        r = await sc.scan(jar, modrinth=False)
        self.assertEqual(r.name, "X")
        self.assertEqual(sc.stats["oneshot"], 2)
        self.assertFalse(sc._serve_ok)
        await sc.close()

    async def test_new_rules_restart_the_daemon(self):
        sc, d, jar = self.make()
        await sc.scan(jar, modrinth=False)
        time.sleep(0.01)
        (sc.rules_cache / "rules.bin").write_bytes(b"new rules")
        await sc.scan(jar, modrinth=False)
        self.assertEqual(len((d / "starts").read_text()), 2)
        await sc.close()


class QueueTest(unittest.TestCase):
    def manager(self):
        m = SandboxManager.__new__(SandboxManager)
        m.pending, m.running, m.parallel, m.health = [], {}, 1, {}
        from collections import deque
        m.durations = deque([100.0, 100.0], maxlen=20)
        return m

    def test_priority_and_eta(self):
        m = self.manager()
        now = time.time()
        m.pending = [Job("a", "", 1, "a.jar", priority=0, queued_at=now - 30),
                     Job("b", "", 1, "b.jar", priority=40, queued_at=now - 10),
                     Job("c", "", 1, "c.jar", priority=15, queued_at=now - 20)]
        order = sorted(m.pending, key=lambda j: (j.priority, -j.queued_at), reverse=True)
        self.assertEqual([j.id for j in order], ["b", "c", "a"])
        self.assertEqual(m.eta("b"), 100)            # nothing ahead
        self.assertEqual(m.eta("a"), 300)            # two ahead
        self.assertEqual(m.eta(priority=50), 100)    # a new, very suspicious job jumps the queue


class SameCodeTest(unittest.TestCase):
    def jar(self, extra_name="fabric.mod.json", extra=b"{}"):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for i in range(4):
                z.writestr(f"a/C{i}.class", f"class {i}".encode())
            z.writestr(extra_name, extra)
        return b.getvalue()

    def test_code_hash_ignores_metadata(self):
        a = orchestrator.code_hash(io.BytesIO(self.jar(extra=b'{"id":"one"}')))
        b = orchestrator.code_hash(io.BytesIO(self.jar(extra=b'{"id":"renamed"}')))
        self.assertTrue(a)
        self.assertEqual(a, b)
        self.assertEqual(orchestrator.code_hash(io.BytesIO(b"not a zip")), "")

    def test_repacked_copy_reuses_result(self):
        svc = service.SandboxService(Path(tempfile.mkdtemp()))
        calls = []

        def fake_run(jar, **kw):
            calls.append(kw)
            return {"verdict": "malicious", "summary": "stole the token", "file": kw.get("name"), "reasons": [], "game": {}}
        with mock.patch.object(orchestrator, "run_sandbox", side_effect=fake_run), \
                mock.patch.object(service, "needs_second_run", return_value=False):
            first = svc.run(self.jar(extra=b'{"id":"one"}'), "evil.jar")
            second = svc.run(self.jar(extra=b'{"id":"two"}'), "renamed.jar")
        self.assertEqual(len(calls), 1)
        self.assertEqual(second["verdict"], "malicious")
        self.assertEqual(second["sameCode"]["file"], "evil.jar")
        self.assertIn("repacked", second["reasons"][0]["text"])
        self.assertNotEqual(first["sha256"], second["sha256"])


class DepCacheTest(unittest.TestCase):
    def test_download_is_cached(self):
        data = b"library bytes"
        sha = hashlib.sha512(data).hexdigest()
        hits = []

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_open(req, timeout=0):
            hits.append(1)
            return Resp(data)
        with mock.patch.object(orchestrator, "STATE_DIR", Path(tempfile.mkdtemp())), \
                mock.patch.object(orchestrator.urllib.request, "urlopen", side_effect=fake_open):
            self.assertEqual(orchestrator._download_verified("https://cdn/x.jar", sha), data)
            self.assertEqual(orchestrator._download_verified("https://cdn/x.jar", sha), data)
            self.assertIsNone(orchestrator._download_verified("https://cdn/y.jar", "0" * 128))
        self.assertEqual(len(hits), 2)  # second call came from the cache


class ParallelTest(unittest.TestCase):
    def test_auto(self):
        self.assertEqual(service.auto_parallel(3), 3)
        self.assertEqual(service.auto_parallel(99), 8)
        with mock.patch.object(os, "cpu_count", return_value=8), \
                mock.patch.object(os, "sysconf", side_effect=lambda k: 4096 if k == "SC_PAGE_SIZE" else 16 * 1024 ** 3 // 4096):
            self.assertEqual(service.auto_parallel(0), 3)   # 16 GB: (16-2)/4.5 = 3
        with mock.patch.object(os, "cpu_count", return_value=2):
            self.assertEqual(service.auto_parallel(0), 1)


if __name__ == "__main__":
    unittest.main()
