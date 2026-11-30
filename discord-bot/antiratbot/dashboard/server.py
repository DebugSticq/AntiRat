"""Admin dashboard: live sandbox runs, queue, sandbox history and reports, scan history, audit log.

Security model
  * No passwords. An admin runs /dashboard in Discord and gets a one-time login link (valid 2 minutes, single use,
    only shown to them). Discord already proved who they are; DASHBOARD_ADMINS (or the bot owner) decides who may.
  * The link opens a confirmation page; the token is only spent by the POST from that page, so link scanners or
    previews cannot use it up or log in with it.
  * Sessions live on the server (only a hash of the session id is stored), expire after 2 h idle / 12 h total and
    can be revoked from the dashboard. Cookie: HttpOnly, SameSite=Strict, Secure (+ __Host- prefix) on HTTPS.
  * Every state-changing call is a JSON POST with a per-session CSRF token and an Origin check.
  * Strict headers: CSP without inline scripts or third-party sources, no framing, no cross-site referrer, no caching; the referrer never leaves the site.
  * All rendering in the browser uses textContent (no HTML from data), and the API never returns request bodies or
    decoy secrets from the sandbox.
  * Binds to 127.0.0.1 by default. HTTPS (reverse proxy or DASHBOARD_TLS_CERT/KEY) is recommended; plain HTTP works
    too, and then sessions are bound to the IP address that signed in, so a cookie read on the way is useless
    elsewhere. Over HTTP the login link and the dashboard data are still readable for anyone on the network path.
  * Login attempts are rate limited; logins, logouts and every action are written to an audit log.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import ssl
import time
from collections import defaultdict, deque
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING, Any

import discord
from aiohttp import web

from .. import __version__

if TYPE_CHECKING:
    from ..bot import AntiRatBot

log = logging.getLogger("antirat.dashboard")

STATIC = Path(__file__).resolve().parent / "static"
LOGIN_TTL = 120
IDLE = 2 * 3600
ABSOLUTE = 12 * 3600
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


class Dashboard:
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        cfg = bot.cfg
        self.secure = cfg.dashboard_url.startswith("https://") or bool(cfg.dashboard_tls_cert)
        self.cookie = "__Host-ar_session" if self.secure else "ar_session"
        self.base_url = cfg.dashboard_url or f"{'https' if cfg.dashboard_tls_cert else 'http'}://{cfg.dashboard_bind}:{cfg.dashboard_port}"
        self.data = cfg.data_dir
        self.key = self._load_key()
        self.tokens: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.owners: set[int] = set()
        self.runner: web.AppRunner | None = None
        self.running = False
        self.sessions_file = self.data / "dashboard-sessions.json"
        self.audit_file = self.data / "dashboard-audit.jsonl"
        self._load_sessions()

    # ------------------------------------------------------------------------------------- secrets
    def _load_key(self) -> bytes:
        p = self.data / "dashboard.key"
        try:
            key = p.read_bytes()
            if len(key) >= 32:
                return key
        except OSError:
            pass
        key = secrets.token_bytes(32)
        p.write_bytes(key)
        os.chmod(p, 0o600)
        return key

    def _hash(self, value: str) -> str:
        return hmac.new(self.key, value.encode(), hashlib.sha256).hexdigest()

    def _load_sessions(self) -> None:
        try:
            data = json.loads(self.sessions_file.read_text(encoding="utf-8"))
            now = time.time()
            self.sessions = {k: v for k, v in data.items() if now - v["created"] < ABSOLUTE and now - v["seen"] < IDLE}
        except (OSError, ValueError, KeyError, TypeError):
            self.sessions = {}

    def _save_sessions(self) -> None:
        tmp = self.sessions_file.with_suffix(".tmp")
        clean = {h: {k: v for k, v in s.items() if not k.startswith("_")} for h, s in self.sessions.items()}
        tmp.write_text(json.dumps(clean), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.sessions_file)

    def audit(self, who: str, action: str, detail: str = "", ip: str = "") -> None:
        entry = {"t": round(time.time(), 1), "who": who, "action": action, "detail": detail[:300], "ip": ip}
        try:
            with self.audit_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        log.info("dashboard: %s %s %s", who, action, detail[:120])

    # ------------------------------------------------------------------------------------- access
    async def refresh_owners(self) -> None:
        try:
            info = await self.bot.application_info()
            owners = {info.owner.id} if info.owner else set()
            if info.team:
                owners |= {m.id for m in info.team.members}
            self.owners = owners
        except discord.HTTPException as ex:
            log.warning("Could not read the bot owner: %s", ex)

    def is_admin(self, user: discord.abc.User) -> bool:
        admins = set(self.bot.cfg.dashboard_admins) or self.owners
        return user.id in admins

    def create_login(self, user: discord.abc.User) -> str:
        now = time.time()
        self.tokens = {k: v for k, v in self.tokens.items() if v["exp"] > now}
        token = secrets.token_urlsafe(32)
        self.tokens[self._hash(token)] = {"user_id": user.id, "name": str(user), "exp": now + LOGIN_TTL}
        self.audit(str(user), "login link created")
        return f"{self.base_url}/login?t={token}"

    def _session(self, request: web.Request) -> dict[str, Any] | None:
        sid = request.cookies.get(self.cookie, "")
        if not sid:
            return None
        h = self._hash(sid)
        s = self.sessions.get(h)
        now = time.time()
        if not s:
            return None
        if not self.secure and s.get("ip") and s["ip"] != (request.remote or ""):
            return None  # plain HTTP: a copied cookie is useless from another address
        if now - s["created"] > ABSOLUTE or now - s["seen"] > IDLE:
            self.sessions.pop(h, None)
            self._save_sessions()
            return None
        if now - s["seen"] > 60:
            s["seen"] = now
            self._save_sessions()
        s["_hash"] = h
        return s

    # ------------------------------------------------------------------------------------- server
    def make_app(self) -> web.Application:
        app = web.Application(middlewares=[self._headers_mw, self._auth_mw], client_max_size=64 * 1024)
        app.router.add_get("/", self.index)
        app.router.add_get("/login", self.login_page)
        app.router.add_get("/favicon.ico", lambda r: web.Response(status=204))
        app.router.add_post("/login", self.login_post)
        app.router.add_static("/static/", STATIC, show_index=False, follow_symlinks=False)
        api = [("GET", "/api/me", self.api_me), ("POST", "/api/logout", self.api_logout),
               ("GET", "/api/overview", self.api_overview), ("GET", "/api/live", self.api_live),
               ("GET", "/api/history", self.api_history), ("GET", "/api/report", self.api_report),
               ("GET", "/api/scans", self.api_scans), ("GET", "/api/audit", self.api_audit),
               ("POST", "/api/sessions/revoke", self.api_revoke), ("POST", "/api/rerun", self.api_rerun),
               ("POST", "/api/queue/cancel", self.api_cancel), ("POST", "/api/forget", self.api_forget),
               ("GET", "/api/screen", self.api_screen), ("GET", "/api/stats", self.api_stats)]
        for method, path, handler in api:
            app.router.add_route(method, path, handler)
        return app

    async def start(self) -> None:
        cfg = self.bot.cfg
        await self.refresh_owners()
        self.runner = web.AppRunner(self.make_app(), access_log=None)
        await self.runner.setup()
        ctx = None
        if cfg.dashboard_tls_cert and cfg.dashboard_tls_key:
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cfg.dashboard_tls_cert, cfg.dashboard_tls_key)
        site = web.TCPSite(self.runner, cfg.dashboard_bind, cfg.dashboard_port, ssl_context=ctx)
        await site.start()
        self.running = True
        if not self.secure and cfg.dashboard_bind not in ("127.0.0.1", "::1", "localhost"):
            log.warning("Dashboard on %s:%d uses plain HTTP - sessions are bound to the client IP; HTTPS "
                        "(reverse proxy or DASHBOARD_TLS_CERT/KEY) is still recommended.", cfg.dashboard_bind,
                        cfg.dashboard_port)
        log.info("Dashboard on %s (admins: %s)", self.base_url,
                 ", ".join(map(str, cfg.dashboard_admins)) or "bot owner")

    async def stop(self) -> None:
        if self.runner:
            await self.runner.cleanup()
        self.running = False

    def _secure_headers(self, request: web.Request, resp: web.StreamResponse | web.HTTPException) -> None:
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"  # no-referrer would turn Origin into "null"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), interest-cohort=()"
        if self.secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"

    @web.middleware
    async def _headers_mw(self, request: web.Request, handler):
        try:
            resp = await handler(request)
        except web.HTTPException as ex:
            self._secure_headers(request, ex)
            raise
        self._secure_headers(request, resp)
        return resp

    def _origin_ok(self, request: web.Request) -> bool:
        origin = request.headers.get("Origin")
        if origin is None:
            return request.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
        return origin == f"{request.scheme}://{request.host}" or origin == self.base_url

    @web.middleware
    async def _auth_mw(self, request: web.Request, handler):
        if not request.path.startswith("/api/"):
            return await handler(request)
        s = self._session(request)
        if s is None:
            return web.json_response({"error": "not signed in"}, status=401)
        if request.method != "GET":
            if not self._origin_ok(request):
                return web.json_response({"error": "bad origin"}, status=403)
            if not hmac.compare_digest(request.headers.get("X-CSRF-Token", ""), s["csrf"]):
                return web.json_response({"error": "bad csrf token"}, status=403)
            if request.content_type != "application/json":
                return web.json_response({"error": "json expected"}, status=415)
        request["session"] = s
        return await handler(request)

    # ------------------------------------------------------------------------------------- pages
    async def index(self, request: web.Request) -> web.StreamResponse:
        return web.FileResponse(STATIC / "index.html")

    def _page(self, title: str, body: str, status: int = 200) -> web.Response:
        html = (f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                f"<title>{escape(title)} · AntiRat</title><link rel=stylesheet href=/static/style.css></head>"
                f"<body class=login><main class=login-card><div class=brand>Anti<span>Rat</span></div>{body}</main></body></html>")
        return web.Response(text=html, content_type="text/html", status=status)

    async def login_page(self, request: web.Request) -> web.Response:
        token = request.query.get("t", "")
        info = self.tokens.get(self._hash(token)) if token else None
        if not info or info["exp"] < time.time():
            return self._page("Link expired", "<h1>Link expired</h1><p>Login links work once and for two minutes. "
                              "Run <code>/dashboard</code> in Discord again.</p>", 410)
        return self._page("Sign in", f"<h1>Admin dashboard</h1><p>Sign in as <b>{escape(info['name'])}</b>?</p>"
                          f"<form method=post action=/login><input type=hidden name=t value='{escape(token, quote=True)}'>"
                          f"<button class=btn type=submit>Sign in</button></form>"
                          f"<p class=muted>Only continue if you just ran /dashboard yourself.</p>")

    async def login_post(self, request: web.Request) -> web.Response:
        ip = request.remote or "?"
        now = time.time()
        fails = self.failures[ip]
        while fails and now - fails[0] > 600:
            fails.popleft()
        if len(fails) >= 10:
            return self._page("Slow down", "<h1>Too many attempts</h1><p>Try again in a few minutes.</p>", 429)
        if not self._origin_ok(request):
            return self._page("Blocked", "<h1>Blocked</h1><p>Cross-site login attempt.</p>", 403)
        form = await request.post()
        token = str(form.get("t", ""))
        info = self.tokens.pop(self._hash(token), None) if token else None
        if not info or info["exp"] < now:
            fails.append(now)
            self.audit("?", "login failed", "invalid or expired link", ip)
            return self._page("Link expired", "<h1>Link expired</h1><p>Run <code>/dashboard</code> in Discord again.</p>", 410)
        sid = secrets.token_urlsafe(32)
        self.sessions[self._hash(sid)] = {"user_id": info["user_id"], "name": info["name"], "created": now, "seen": now,
                                          "csrf": secrets.token_urlsafe(24), "ip": ip,
                                          "agent": request.headers.get("User-Agent", "")[:120]}
        self._save_sessions()
        self.audit(info["name"], "signed in", "", ip)
        resp = web.Response(status=303, headers={"Location": "/"})
        resp.set_cookie(self.cookie, sid, max_age=ABSOLUTE, path="/", secure=self.secure, httponly=True, samesite="Strict")
        return resp

    # ------------------------------------------------------------------------------------- API
    @staticmethod
    def _who(request: web.Request) -> str:
        return request["session"]["name"]

    async def _json(self, request: web.Request) -> dict[str, Any]:
        try:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    async def api_me(self, request: web.Request) -> web.Response:
        s = request["session"]
        return web.json_response({"name": s["name"], "userId": str(s["user_id"]), "csrf": s["csrf"],
                                  "insecure": not self.secure and self.bot.cfg.dashboard_bind not in ("127.0.0.1", "::1"),
                                  "version": __version__})

    async def api_logout(self, request: web.Request) -> web.Response:
        s = request["session"]
        self.sessions.pop(s["_hash"], None)
        self._save_sessions()
        self.audit(s["name"], "signed out", "", request.remote or "")
        resp = web.json_response({"ok": True})
        resp.del_cookie(self.cookie, path="/")
        return resp

    async def api_overview(self, request: web.Request) -> web.Response:
        bot, sb = self.bot, self.bot.sandbox
        stats = bot.store.get("stats", default={}) or {}
        return web.json_response({
            "bot": {"version": __version__, "user": str(bot.user) if bot.user else "", "guilds": len(bot.guilds),
                    "uptime": int(time.time() - bot.started), "latencyMs": round(bot.latency * 1000) if bot.latency == bot.latency else None,
                    "publicMode": bot.cfg.public_mode},
            "scanner": {"ready": bot.scanner.available(), "version": bot.scanner.installed_version},
            "stats": stats,
            "scans": bot.scanlog.stats(),
            "sandbox": {"enabled": bot.cfg.sandbox_enabled, "ready": sb.ready, "problem": sb.problem, "remote": sb.remote,
                        "parallel": sb.parallel, "queue": sb.position(), "health": sb.health},
        })

    async def api_live(self, request: web.Request) -> web.Response:
        sb = self.bot.sandbox
        if not self.bot.cfg.sandbox_enabled:
            return web.json_response({"runs": [], "queue": [], "disabled": True})
        try:
            return web.json_response(await sb.live())
        except Exception as ex:
            return web.json_response({"runs": [], "queue": sb.queue_view(), "error": str(ex)[:200]})

    def _paging(self, request: web.Request) -> tuple[int, int, str, str]:
        def num(k: str, d: int) -> int:
            try:
                return int(request.query.get(k, d))
            except ValueError:
                return d
        return (max(1, min(200, num("limit", 50))), max(0, num("offset", 0)), request.query.get("q", "")[:100],
                request.query.get("verdict", "")[:20])

    async def api_history(self, request: web.Request) -> web.Response:
        if not self.bot.cfg.sandbox_enabled:
            return web.json_response({"total": 0, "items": []})

        def num(k: str) -> int:
            try:
                return max(0, int(request.query.get(k, 0)))
            except ValueError:
                return 0
        try:
            return web.json_response(await self.bot.sandbox.history_list(
                *self._paging(request), request.query.get("host", "")[:120], request.query.get("tech", "")[:60],
                num("since"), num("until")))
        except Exception as ex:
            return web.json_response({"total": 0, "items": [], "error": str(ex)[:200]})

    async def api_screen(self, request: web.Request) -> web.Response:
        """Latest picture of a running game (PNG from the sandbox worker)."""
        if not self.bot.cfg.sandbox_enabled:
            return web.Response(status=404)
        try:
            png = await self.bot.sandbox.screen(request.query.get("run", "")[:32])
        except Exception:
            png = None
        if not png:
            return web.Response(status=404)
        return web.Response(body=png, content_type="image/png", headers={"Cache-Control": "no-store"})

    async def api_stats(self, request: web.Request) -> web.Response:
        if not self.bot.cfg.sandbox_enabled:
            return web.json_response({"disabled": True})
        try:
            return web.json_response(await self.bot.sandbox.stats())
        except Exception as ex:
            return web.json_response({"error": str(ex)[:200]})

    async def api_report(self, request: web.Request) -> web.Response:
        run_id = request.query.get("id", "")[:32]
        try:
            item = await self.bot.sandbox.report(run_id)
        except Exception as ex:
            return web.json_response({"error": str(ex)[:200]}, status=502)
        return web.json_response(item) if item else web.json_response({"error": "unknown run"}, status=404)

    async def api_scans(self, request: web.Request) -> web.Response:
        return web.json_response(await asyncio.to_thread(self.bot.scanlog.query, *self._paging(request)))

    async def api_audit(self, request: web.Request) -> web.Response:
        try:
            lines = self.audit_file.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]
        except OSError:
            lines = []
        entries = []
        for l in reversed(lines):
            try:
                entries.append(json.loads(l))
            except ValueError:
                continue
        me = request["session"]["_hash"]
        sessions = [{"id": h[:16], "name": s["name"], "created": s["created"], "seen": s["seen"], "ip": s.get("ip", ""),
                     "agent": s.get("agent", ""), "current": h == me} for h, s in self.sessions.items()]
        return web.json_response({"entries": entries, "sessions": sessions})

    async def api_revoke(self, request: web.Request) -> web.Response:
        sid = str((await self._json(request)).get("id", ""))
        hit = [h for h in self.sessions if h.startswith(sid)] if len(sid) == 16 else []
        for h in hit:
            self.sessions.pop(h, None)
        self._save_sessions()
        self.audit(self._who(request), "revoked session", sid, request.remote or "")
        return web.json_response({"revoked": len(hit)})

    async def api_rerun(self, request: web.Request) -> web.Response:
        run_id = str((await self._json(request)).get("id", ""))[:32]
        s = request["session"]
        try:
            new_id = await self.bot.sandbox.rerun(run_id, {"user": s["name"], "userId": str(s["user_id"]), "source": "dashboard re-run"})
        except Exception as ex:
            return web.json_response({"error": str(ex)[:200]}, status=400)
        self.audit(s["name"], "re-ran sandbox", f"{run_id} -> {new_id}", request.remote or "")
        return web.json_response({"runId": new_id})

    async def api_cancel(self, request: web.Request) -> web.Response:
        job_id = str((await self._json(request)).get("id", ""))[:32]
        job = await self.bot.sandbox.cancel(job_id)
        if job is None:
            return web.json_response({"error": "not waiting (already running or done)"}, status=404)
        self.audit(self._who(request), "cancelled queued run", job.display, request.remote or "")
        scan = self.bot.get_cog("Scan")
        if scan is not None and job.channel_id:
            try:
                ch = await scan._channel(job)  # type: ignore[union-attr]
                em = discord.Embed(colour=0x2B2D31, title="Sandbox run cancelled",
                                   description=f"**{job.display}** was removed from the queue by the AntiRat team.")
                if ch is not None and job.status_id:
                    await ch.get_partial_message(job.status_id).edit(embed=em)
            except discord.HTTPException:
                pass
        return web.json_response({"ok": True})

    async def api_forget(self, request: web.Request) -> web.Response:
        sha = str((await self._json(request)).get("sha", "")).lower()[:64]
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            return web.json_response({"error": "bad sha256"}, status=400)
        n = await self.bot.sandbox.forget(sha)
        self.audit(self._who(request), "cleared cached result", sha, request.remote or "")
        return web.json_response({"forgotten": n})
