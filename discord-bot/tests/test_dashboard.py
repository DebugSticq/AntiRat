"""Security and API tests for the admin dashboard (no Discord connection needed)."""
from __future__ import annotations

import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from antiratbot.dashboard.server import Dashboard  # noqa: E402
from antiratbot.scanlog import ScanLog  # noqa: E402


class FakeSandbox:
    ready, problem, remote, parallel, health = True, "ok", True, 2, {"engine": "2", "stats": {"verdicts": {"nothing": 1}}}

    def __init__(self):
        self.cancelled, self.reruns = [], []

    def position(self):
        return 0

    def queue_view(self):
        return [{"id": "job1", "state": "waiting", "display": "a.jar", "user": "u", "userId": 1, "guild": "g", "source": "upload",
                 "queuedAt": time.time(), "startedAt": None}]

    async def live(self):
        return {"runs": [], "parallel": 2, "queue": self.queue_view()}

    async def history_list(self, limit, offset, q, verdict, host="", tech="", since=0, until=0):
        self.last_filter = (q, verdict, host, tech, since, until)
        return {"total": 1, "items": [{"id": "r1", "file": "<img src=x onerror=alert(1)>.jar", "verdict": "nothing"}]}

    async def screen(self, run_id):
        return b"\x89PNG\r\n\x1a\nfake" if run_id == "r1" else None

    async def stats(self):
        return {"days": [], "top": {}, "testsuite": None, "health": {"cpus": 2}}

    async def report(self, run_id):
        return {"id": run_id, "report": {"verdict": "nothing"}} if run_id == "r1" else None

    async def rerun(self, run_id, requester):
        self.reruns.append((run_id, requester))
        return "r2"

    async def cancel(self, job_id):
        self.cancelled.append(job_id)
        return SimpleNamespace(display="a.jar", channel_id=None, status_id=None) if job_id == "job1" else None

    async def forget(self, sha):
        return 1


class User:
    def __init__(self, uid, name):
        self.id, self.name = uid, name

    def __str__(self):
        return self.name


def make_bot(admins=(42,), url="http://dash.test"):
    data = Path(tempfile.mkdtemp())
    cfg = SimpleNamespace(data_dir=data, dashboard_url=url, dashboard_bind="127.0.0.1", dashboard_port=0,
                          dashboard_admins=admins, dashboard_tls_cert="", dashboard_tls_key="", sandbox_enabled=True,
                          public_mode=False)
    store = SimpleNamespace(get=lambda *a, default=None: {"scans": 3, "rats": 1})
    return SimpleNamespace(cfg=cfg, store=store, sandbox=FakeSandbox(), scanlog=ScanLog(data / "scans.jsonl"),
                           scanner=SimpleNamespace(available=lambda: True, installed_version="1.5.0"),
                           user="AntiRat#0001", guilds=[1, 2], started=time.time() - 100, latency=0.05,
                           get_cog=lambda name: None)


class DashboardTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot = make_bot()
        self.d = Dashboard(self.bot)
        self.client = TestClient(TestServer(self.d.make_app()))
        await self.client.start_server()
        self.origin = "http://dash.test"

    async def asyncTearDown(self):
        await self.client.close()

    async def login(self, user_id=42, name="admin#1"):
        url = self.d.create_login(User(user_id, name))
        token = url.split("t=", 1)[1]
        r = await self.client.post("/login", data={"t": token}, headers={"Origin": self.origin}, allow_redirects=False)
        self.assertEqual(r.status, 303)
        cookie = r.cookies[self.d.cookie]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Strict")
        me = await (await self.client.get("/api/me")).json()
        return token, me

    async def test_requires_login(self):
        for path in ("/api/me", "/api/overview", "/api/live", "/api/history", "/api/scans", "/api/audit"):
            r = await self.client.get(path)
            self.assertEqual(r.status, 401, path)
        r = await self.client.post("/api/rerun", json={"id": "r1"})
        self.assertEqual(r.status, 401)

    async def test_security_headers(self):
        r = await self.client.get("/")
        self.assertEqual(r.status, 200)
        csp = r.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Referrer-Policy"], "same-origin")
        r = await self.client.get("/api/me")
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        r = await self.client.get("/static/app.js")
        self.assertEqual(r.status, 200)
        r = await self.client.get("/static/../server.py")
        self.assertIn(r.status, (403, 404))

    async def test_login_flow_one_time(self):
        url = self.d.create_login(User(42, "admin#1"))
        token = url.split("t=", 1)[1]
        page = await self.client.get(f"/login?t={token}")
        self.assertEqual(page.status, 200)  # confirmation page, token not spent yet
        self.assertIn("admin#1", await page.text())
        r = await self.client.post("/login", data={"t": token}, headers={"Origin": self.origin}, allow_redirects=False)
        self.assertEqual(r.status, 303)
        again = await self.client.post("/login", data={"t": token}, headers={"Origin": self.origin}, allow_redirects=False)
        self.assertEqual(again.status, 410)
        self.assertEqual((await self.client.get(f"/login?t={token}")).status, 410)

    async def test_expired_and_cross_site_login(self):
        url = self.d.create_login(User(42, "a"))
        token = url.split("t=", 1)[1]
        r = await self.client.post("/login", data={"t": token}, headers={"Origin": "https://evil.example"}, allow_redirects=False)
        self.assertEqual(r.status, 403)
        for v in self.d.tokens.values():
            v["exp"] = time.time() - 1
        r = await self.client.post("/login", data={"t": token}, headers={"Origin": self.origin}, allow_redirects=False)
        self.assertEqual(r.status, 410)

    async def test_login_rate_limit(self):
        for _ in range(10):
            await self.client.post("/login", data={"t": "nope"}, headers={"Origin": self.origin})
        r = await self.client.post("/login", data={"t": "nope"}, headers={"Origin": self.origin})
        self.assertEqual(r.status, 429)

    async def test_csrf_and_origin(self):
        _, me = await self.login()
        r = await self.client.post("/api/rerun", json={"id": "r1"}, headers={"Origin": self.origin})
        self.assertEqual(r.status, 403)  # no CSRF token
        r = await self.client.post("/api/rerun", json={"id": "r1"}, headers={"Origin": "https://evil.example", "X-CSRF-Token": me["csrf"]})
        self.assertEqual(r.status, 403)
        r = await self.client.post("/api/rerun", data="id=r1", headers={"Origin": self.origin, "X-CSRF-Token": me["csrf"],
                                                                         "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status, 415)
        r = await self.client.post("/api/rerun", json={"id": "r1"}, headers={"Origin": self.origin, "X-CSRF-Token": me["csrf"]})
        self.assertEqual(r.status, 200)
        self.assertEqual((await r.json())["runId"], "r2")
        self.assertEqual(self.bot.sandbox.reruns[0][1]["user"], "admin#1")

    async def test_api_and_audit(self):
        _, me = await self.login()
        o = await (await self.client.get("/api/overview")).json()
        self.assertEqual(o["sandbox"]["parallel"], 2)
        live = await (await self.client.get("/api/live")).json()
        self.assertEqual(live["queue"][0]["id"], "job1")
        h = {"Origin": self.origin, "X-CSRF-Token": me["csrf"]}
        r = await self.client.post("/api/queue/cancel", json={"id": "job1"}, headers=h)
        self.assertEqual(r.status, 200)
        r = await self.client.post("/api/forget", json={"sha": "zz"}, headers=h)
        self.assertEqual(r.status, 400)
        r = await self.client.post("/api/forget", json={"sha": "a" * 64}, headers=h)
        self.assertEqual(r.status, 200)
        self.assertEqual((await self.client.get("/api/report?id=nope")).status, 404)
        r = await self.client.get("/api/screen?run=r1")
        self.assertEqual((r.status, r.content_type), (200, "image/png"))
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual((await self.client.get("/api/screen?run=nope")).status, 404)
        self.assertEqual((await (await self.client.get("/api/stats")).json())["health"]["cpus"], 2)
        await self.client.get("/api/history?host=discord.com&tech=clipper&since=100&until=200&q=x")
        self.assertEqual(self.bot.sandbox.last_filter, ("x", "", "discord.com", "clipper", 100, 200))
        audit = await (await self.client.get("/api/audit")).json()
        actions = [e["action"] for e in audit["entries"]]
        self.assertIn("signed in", actions)
        self.assertIn("cancelled queued run", actions)
        self.assertEqual(len(audit["sessions"]), 1)
        self.assertTrue(audit["sessions"][0]["current"])

    async def test_logout_and_revoke(self):
        _, me = await self.login()
        h = {"Origin": self.origin, "X-CSRF-Token": me["csrf"]}
        r = await self.client.post("/api/logout", json={}, headers=h)
        self.assertEqual(r.status, 200)
        self.client.session.cookie_jar.clear()
        self.assertEqual((await self.client.get("/api/me")).status, 401)
        # a second session (another browser) revoked from the first
        _, me = await self.login()
        extra = "f" * 64
        self.d.sessions[extra] = {"user_id": 42, "name": "admin#1", "created": time.time(), "seen": time.time(), "csrf": "x"}
        r = await self.client.post("/api/sessions/revoke", json={"id": extra[:16]}, headers={"Origin": self.origin, "X-CSRF-Token": me["csrf"]})
        self.assertEqual((await r.json())["revoked"], 1)
        self.assertNotIn(extra, self.d.sessions)

    async def test_session_store_has_no_raw_ids(self):
        await self.login()
        raw = (self.bot.cfg.data_dir / "dashboard-sessions.json").read_text()
        sid = self.client.session.cookie_jar.filter_cookies(self.client.make_url("/"))
        for morsel in sid.values():
            self.assertNotIn(morsel.value, raw)
        self.assertNotIn("_hash", raw)

    async def test_http_session_bound_to_ip(self):
        await self.login()
        for sess in self.d.sessions.values():
            self.assertEqual(sess["ip"], "127.0.0.1")
            sess["ip"] = "203.0.113.9"  # as if the cookie were used from another address
        self.assertEqual((await self.client.get("/api/me")).status, 401)

    async def test_idle_timeout(self):
        await self.login()
        for s in self.d.sessions.values():
            s["seen"] = time.time() - 3 * 3600
        self.assertEqual((await self.client.get("/api/me")).status, 401)

    async def test_admin_check(self):
        self.assertTrue(self.d.is_admin(SimpleNamespace(id=42)))
        self.assertFalse(self.d.is_admin(SimpleNamespace(id=7)))
        bot = make_bot(admins=())
        d = Dashboard(bot)
        d.owners = {99}
        self.assertTrue(d.is_admin(SimpleNamespace(id=99)))
        self.assertFalse(d.is_admin(SimpleNamespace(id=42)))

    async def test_https_cookie_and_hsts(self):
        bot = make_bot(url="https://dash.example")
        d = Dashboard(bot)
        async with TestClient(TestServer(d.make_app())) as c:
            token = d.create_login(User(42, "a")).split("t=", 1)[1]
            r = await c.post("/login", data={"t": token}, headers={"Origin": "https://dash.example"}, allow_redirects=False)
            self.assertEqual(r.status, 303)
            self.assertTrue(d.cookie.startswith("__Host-"))
            set_cookie = r.headers["Set-Cookie"]
            for part in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
                self.assertIn(part, set_cookie)
            self.assertNotIn("Domain", set_cookie)
            self.assertIn("max-age", r.headers["Strict-Transport-Security"])

    async def test_moderator_role(self):
        with mock.patch.dict(os.environ, {"DASHBOARD_MODERATORS": "7"}):
            self.assertEqual(self.d.role_of(User(7, "mod")), "moderator")
            self.assertIsNone(self.d.role_of(User(8, "nobody")))
            _, me = await self.login(7, "mod#1")
            self.assertEqual(me["role"], "moderator")
            h = {"Origin": self.origin, "X-CSRF-Token": me["csrf"]}
            self.assertEqual((await self.client.get("/api/history")).status, 200)
            self.assertEqual((await self.client.post("/api/rerun", json={"id": "r1"}, headers=h)).status, 200)
            for path, body in (("/api/forget", {"sha": "a" * 64}), ("/api/queue/cancel", {"id": "job1"}),
                               ("/api/sessions/revoke", {"id": "x" * 16})):
                self.assertEqual((await self.client.post(path, json=body, headers=h)).status, 403, path)
            self.assertEqual((await self.client.get("/api/audit")).status, 403)
            self.assertEqual((await self.client.post("/api/crawl", json={"url": "https://example.com"}, headers=h)).status, 403)
        # removed from the setting: the session stops working at once
        self.assertEqual((await self.client.get("/api/me")).status, 401)

    async def test_crawl_refuses_internal(self):
        _, me = await self.login()
        h = {"Origin": self.origin, "X-CSRF-Token": me["csrf"]}
        for url in ("http://127.0.0.1:8080/", "http://localhost/", "file:///etc/passwd"):
            r = await self.client.post("/api/crawl", json={"url": url}, headers=h)
            self.assertEqual(r.status, 400, url)

    async def test_public_report_page(self):
        sha = "ab" * 32
        self.assertEqual((await self.client.get(f"/r/{sha}")).status, 404)  # off by default

        async def history_list(limit, offset, q, verdict, *a):
            return {"total": 1, "items": [{"id": "p1", "sha256": sha}]}

        async def report(run_id):
            return {"id": run_id, "sha256": sha, "started": time.time(), "requester": {"user": "secret-user"},
                    "report": {"verdict": "malicious", "modName": "<b>x</b>", "summary": "sent the decoy session token",
                               "reasons": [{"level": "bad", "text": "sent to discord.com/api/webhooks/123/SECRETTOKEN"}],
                               "http": [{"host": "discord.com"}], "canariesSent": [{"what": "Discord token", "value": "zzz"}]}}
        self.bot.sandbox.history_list, self.bot.sandbox.report = history_list, report
        with mock.patch.dict(os.environ, {"DASHBOARD_PUBLIC_REPORTS": "true"}):
            r = await self.client.get(f"/r/{sha}")
            self.assertEqual(r.status, 200)
            text = await r.text()
            self.assertIn("Malicious behaviour observed", text)
            self.assertIn("discord.com", text)
            self.assertNotIn("SECRETTOKEN", text)
            self.assertNotIn("secret-user", text)
            self.assertNotIn("<b>x</b>", text)
            self.assertEqual((await self.client.get("/r/not-a-hash")).status, 404)

    async def test_frontend_never_uses_innerhtml(self):
        js = (Path(__file__).resolve().parent.parent / "antiratbot" / "dashboard" / "static" / "app.js").read_text()
        self.assertIsNone(re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", js))


if __name__ == "__main__":
    unittest.main()
