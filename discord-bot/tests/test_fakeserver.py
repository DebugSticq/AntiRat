"""Fake multiplayer server: Minestom version choice, Minestom + ViaProxy start-up and the vanilla fallback."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sandbox" / "runner"))
sys.path.insert(0, str(ROOT / "sandbox" / "runner" / "fakeserver"))

import launch  # noqa: E402
import prepare_fakeserver as pf  # noqa: E402


class FakeProc:
    def __init__(self):
        self.killed = False

    def poll(self):
        return -9 if self.killed else None

    def kill(self):
        self.killed = True

    def wait(self):
        return 0


class PickMinestom(unittest.TestCase):
    VERSIONS = ["2026.08.07-26.2", "2026.10.07-26.2", "2026.12.05a-26.2", "2026.12.07a-26.3", "2026.09.01-26.3",
                "main-SNAPSHOT", "2026.12.06-26.2"]

    def test_exact_version_newest(self):
        self.assertEqual(pf.pick_minestom(self.VERSIONS, "26.3"), "2026.12.07a-26.3")
        self.assertEqual(pf.pick_minestom(self.VERSIONS, "26.2"), "2026.12.06-26.2")

    def test_no_build_for_version_takes_newest(self):
        self.assertEqual(pf.pick_minestom(self.VERSIONS, "26.4"), "2026.12.07a-26.3")
        with self.assertRaises(RuntimeError):
            pf.pick_minestom(["main-SNAPSHOT"], "26.3")

    def test_mc_of(self):
        self.assertEqual(pf.mc_of("2026.12.07a-26.3"), "26.3")
        self.assertEqual(pf.mc_of("x"), "")


class StartServer(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.fs = self.tmp / "fakeserver"
        self.fs.mkdir()
        (self.tmp / "out").mkdir()
        self.saved = (launch.OUT, launch.FAKESERVER, launch._spawn, launch._port_open, launch.start_vanilla)
        launch.OUT, launch.FAKESERVER = self.tmp / "out", self.fs
        launch._port_open = lambda port: True
        launch._server_procs.clear()
        self.spawned: list[tuple[str, list[str], dict]] = []
        self.vanilla = []
        launch.start_vanilla = lambda world: self.vanilla.append(world) or "vanilla-proc"
        for k in ("mpServer", "mpFallback", "serverSeconds", "serverChat"):
            launch.status.pop(k, None)
        launch.status.update(worldJoined=False, startedAt=None, worldAt=None)

        def spawn(cmd, cwd, tag, on_line, extra_env=None):
            self.spawned.append((tag, cmd, extra_env or {}))
            if tag == "minestom":
                on_line("[main] INFO Starting")
                on_line("FAKESERVER READY 26.2 775")
                self.minestom_line = on_line
            if tag == "viaproxy":
                on_line("[12:00:00] [main/INFO] Binding proxy server to 127.0.0.1:25565")
            return FakeProc()
        launch._spawn = spawn

    def tearDown(self):
        launch.OUT, launch.FAKESERVER, launch._spawn, launch._port_open, launch.start_vanilla = self.saved

    def info(self, server_mc, client_mc="26.3", viaproxy=True):
        (self.fs / "info.json").write_text(json.dumps({"clientMc": client_mc, "serverMc": server_mc,
                                                        "minestom": f"2026.12.05a-{server_mc}",
                                                        "viaproxy": "3.4.14" if viaproxy else "", "errors": []}))
        (self.fs / "fakeserver.jar").write_bytes(b"PK")
        if viaproxy:
            (self.fs / "viaproxy.jar").write_bytes(b"PK")

    def test_same_version_runs_minestom_alone_on_25565(self):
        self.info("26.3")
        proc = launch.start_server({"SB_MP_HOST": "mc.hypixel.net"}, True)
        self.assertIsInstance(proc, FakeProc)
        self.assertEqual([t for t, _, _ in self.spawned], ["minestom"])
        self.assertEqual(self.spawned[0][2]["FS_PORT"], "25565")
        self.assertEqual(self.spawned[0][2]["FS_HOST"], "mc.hypixel.net")
        self.assertEqual(launch.status["mpServer"], "Minestom 2026.12.05a-26.3")
        self.assertEqual(self.vanilla, [])

    def test_other_version_puts_viaproxy_in_front(self):
        self.info("26.2")
        proc = launch.start_server({}, True)
        self.assertIsInstance(proc, FakeProc)
        self.assertEqual([t for t, _, _ in self.spawned], ["minestom", "viaproxy"])
        self.assertEqual(self.spawned[0][2]["FS_PORT"], "25566")
        vp = self.spawned[1][1]
        self.assertIn("cli", vp)
        self.assertEqual(vp[vp.index("--bind-address") + 1], "127.0.0.1:25565")
        self.assertEqual(vp[vp.index("--target-address") + 1], "127.0.0.1:25566")
        self.assertIn("ViaProxy 3.4.14 (26.3 -> 26.2)", launch.status["mpServer"])

    def test_join_and_chat_lines(self):
        self.info("26.3")
        launch.start_server({}, True)
        launch.status["startedAt"] = 1.0
        self.minestom_line("FAKESERVER COMMAND login")
        self.minestom_line("FAKESERVER JOIN Player 775")
        self.assertTrue(launch.status["worldJoined"])
        self.assertEqual(launch.status["phase"], "world")
        self.assertEqual(launch.status["serverChat"], ["command login"])

    def test_falls_back_to_vanilla(self):
        launch.start_server({}, False)  # no info.json at all
        self.assertEqual(self.vanilla, [False])
        self.assertIn("no Minestom", launch.status["mpFallback"])
        self.info("26.2", viaproxy=False)
        launch.start_server({}, True)
        self.assertIn("no ViaProxy", launch.status["mpFallback"])
        self.assertEqual(len(self.vanilla), 2)

    def test_vanilla_switch_skips_minestom(self):
        self.info("26.3")
        self.assertEqual(launch.start_server({"SB_MP_SERVER": "vanilla"}, True), "vanilla-proc")
        self.assertEqual(self.spawned, [])


if __name__ == "__main__":
    unittest.main()
