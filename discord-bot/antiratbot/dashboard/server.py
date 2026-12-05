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
  * Two roles: admins (DASHBOARD_ADMINS / bot owner) may do everything; moderators (DASHBOARD_MODERATORS) see
    everything except the audit log and may re-run, but not cancel, clear cached results or revoke sessions.
  * Optional public result pages (DASHBOARD_PUBLIC_REPORTS=true): /r/<sha256> shows the verdict of a file without a
    login - no requester, no server, no decoy values, webhook tokens masked. Off by default.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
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
ADMIN_ONLY = {"/api/audit", "/api/sessions/revoke", "/api/queue/cancel", "/api/forget", "/api/crawl"}
PUBLIC_RX = re.compile(r"^[0-9a-f]{64}$")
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
        self.crawls: dict[str, dict[str, Any]] = {}  # site map jobs (in memory)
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

    @staticmethod
    def moderators() -> set[int]:
        return {int(x) for x in os.environ.get("DASHBOARD_MODERATORS", "").replace(" ", "").split(",") if x.isdigit()}

    def role_of(self, user: discord.abc.User) -> str | None:
        return "admin" if self.is_admin(user) else "moderator" if user.id in self.moderators() else None

    def create_login(self, user: discord.abc.User) -> str:
        now = time.time()
        self.tokens = {k: v for k, v in self.tokens.items() if v["exp"] > now}
        token = secrets.token_urlsafe(32)
        self.tokens[self._hash(token)] = {"user_id": user.id, "name": str(user), "exp": now + LOGIN_TTL,
                                          "role": self.role_of(user) or "moderator"}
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
        # the role follows the current settings (removing someone from DASHBOARD_ADMINS takes effect at once)
        uid = s["user_id"]
        admins = set(self.bot.cfg.dashboard_admins) or self.owners
        s["role"] = "admin" if uid in admins else "moderator" if uid in self.moderators() else None
        if s["role"] is None:
            self.sessions.pop(h, None)
            self._save_sessions()
            return None
        s["_hash"] = h
        return s

    # ------------------------------------------------------------------------------------- server
    def make_app(self) -> web.Application:
        app = web.Application(middlewares=[self._headers_mw, self._auth_mw], client_max_size=64 * 1024)
        app.router.add_get("/", self.index)
        app.router.add_get("/login", self.login_page)
        app.router.add_get("/favicon.ico", lambda r: web.Response(status=204))
        app.router.add_get("/r/{sha}", self.public_report)
        app.router.add_post("/login", self.login_post)
        app.router.add_static("/static/", STATIC, show_index=False, follow_symlinks=False)
        api = [("GET", "/api/me", self.api_me), ("POST", "/api/logout", self.api_logout),
               ("GET", "/api/overview", self.api_overview), ("GET", "/api/live", self.api_live),
               ("GET", "/api/history", self.api_history), ("GET", "/api/report", self.api_report),
               ("GET", "/api/scans", self.api_scans), ("GET", "/api/audit", self.api_audit),
               ("POST", "/api/sessions/revoke", self.api_revoke), ("POST", "/api/rerun", self.api_rerun),
               ("POST", "/api/queue/cancel", self.api_cancel), ("POST", "/api/forget", self.api_forget),
               ("GET", "/api/screen", self.api_screen), ("GET", "/api/stats", self.api_stats),
               ("GET", "/api/endpoints", self.api_endpoints), ("POST", "/api/crawl", self.api_crawl),
               ("GET", "/api/crawl/status", self.api_crawl_status)]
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
        if s["role"] != "admin" and request.path in ADMIN_ONLY:
            return web.json_response({"error": "admins only"}, status=403)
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

    async def public_report(self, request: web.Request) -> web.Response:
        """Read-only result page for a file hash (opt-in). Rendered on the server, no script."""
        sha = request.match_info.get("sha", "").lower()
        if os.environ.get("DASHBOARD_PUBLIC_REPORTS", "").lower() not in ("1", "true", "yes", "on") or \
                not PUBLIC_RX.match(sha) or not self.bot.cfg.sandbox_enabled:
            return self._page("Not found", "<h1>Not found</h1>", 404)
        ip = request.remote or "?"
        hits = self.failures["pub:" + ip]
        now = time.time()
        while hits and now - hits[0] > 60:
            hits.popleft()
        if len(hits) >= 30:
            return self._page("Slow down", "<h1>Too many requests</h1>", 429)
        hits.append(now)
        try:
            found = await self.bot.sandbox.history_list(1, 0, sha, "")
            items = [i for i in found.get("items", []) if i.get("sha256") == sha]
            item = await self.bot.sandbox.report(items[0]["id"]) if items else None
        except Exception:
            item = None
        if not item:
            return self._page("Unknown file", "<h1>Unknown file</h1><p>This file has not been analysed in the sandbox.</p>", 404)
        return self._page("Sandbox result", public_html(item))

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
                                          "role": info.get("role", "moderator"),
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
        return web.json_response({"name": s["name"], "userId": str(s["user_id"]), "csrf": s["csrf"], "role": s["role"],
                                  "publicReports": os.environ.get("DASHBOARD_PUBLIC_REPORTS", "").lower() in ("1", "true", "yes", "on"),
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

    async def api_endpoints(self, request: web.Request) -> web.Response:
        """Paths sandboxed mods used on a host (our own history - nothing is sent to the host)."""
        host = re.sub(r"[^a-z0-9.\-]", "", request.query.get("host", "").lower())[:120]
        if not host or not self.bot.cfg.sandbox_enabled:
            return web.json_response({"host": host, "paths": [], "runs": 0})
        try:
            return web.json_response(await self.bot.sandbox.endpoints(host))
        except Exception as ex:
            return web.json_response({"error": str(ex)[:200]}, status=502)

    async def api_crawl(self, request: web.Request) -> web.Response:
        """Starts a polite site map of a website (admins only, one at a time per admin)."""
        from . import crawler
        body = await self._json(request)
        url = str(body.get("url", "")).strip()[:500]
        try:
            pages = max(1, min(crawler.MAX_PAGES_LIMIT, int(body.get("pages", 60))))
        except (TypeError, ValueError):
            pages = 60
        who = self._who(request)
        mine = [j for j in self.crawls.values() if j["who"] == who and j["state"] == "running"]
        if mine:
            return web.json_response({"error": "a site map of yours is still running"}, status=429)
        if sum(j["state"] == "running" for j in self.crawls.values()) >= 2:
            return web.json_response({"error": "two site maps are already running - try again in a minute"}, status=429)
        try:
            await crawler.check_target(url if "://" in url else "https://" + url)
        except crawler.CrawlError as ex:
            return web.json_response({"error": str(ex)}, status=400)
        job_id = secrets.token_hex(8)
        job: dict[str, Any] = {"id": job_id, "who": who, "url": url, "state": "running", "done": 0, "limit": pages,
                               "started": time.time()}
        self.crawls[job_id] = job
        for old in sorted(self.crawls, key=lambda k: self.crawls[k]["started"])[:-10]:
            if self.crawls[old]["state"] != "running":
                del self.crawls[old]

        def progress(done: int, limit: int) -> None:
            job["done"] = done

        async def run() -> None:
            try:
                job["result"] = await crawler.site_map(url, pages, progress)
                job["state"] = "done"
            except crawler.CrawlError as ex:
                job["state"], job["error"] = "failed", str(ex)
            except Exception as ex:
                log.exception("site map")
                job["state"], job["error"] = "failed", f"{type(ex).__name__}: {ex}"[:300]

        asyncio.create_task(run())
        self.audit(who, "site map", url, request.remote or "")
        return web.json_response({"id": job_id})

    async def api_crawl_status(self, request: web.Request) -> web.Response:
        job = self.crawls.get(request.query.get("id", "")[:16])
        if job is None or job["who"] != self._who(request):
            return web.json_response({"error": "unknown"}, status=404)
        return web.json_response({k: v for k, v in job.items() if k != "who"})

    async def api_forget(self, request: web.Request) -> web.Response:
        sha = str((await self._json(request)).get("sha", "")).lower()[:64]
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            return web.json_response({"error": "bad sha256"}, status=400)
        n = await self.bot.sandbox.forget(sha)
        self.audit(self._who(request), "cleared cached result", sha, request.remote or "")
        return web.json_response({"forgotten": n})


# ------------------------------------------------------------------------------------- public result page
_MASK = re.compile(r"(/api/webhooks/\d+/)[^\s/)]+|(/bot\d+:)[A-Za-z0-9_-]+")


def _mask(text: str) -> str:
    return _MASK.sub(lambda m: (m.group(1) or m.group(2)) + "…", str(text))


def public_html(item: dict[str, Any]) -> str:
    """What anyone may see about a file: verdict, findings, contacted hosts. Nothing about who sent it."""
    r = item.get("report") or {}
    verdict = r.get("verdict") or item.get("verdict") or "failed"
    label = {"malicious": "Malicious behaviour observed", "suspicious": "Suspicious behaviour observed",
             "nothing": "Nothing malicious observed", "failed": "Inconclusive - the mod did not run"}.get(verdict, verdict)
    cls = {"malicious": "bad", "suspicious": "warn", "nothing": "good"}.get(verdict, "neutral")
    reasons = [x for x in r.get("reasons") or [] if x.get("level") in ("bad", "warn")]
    hosts = sorted({str(h.get("host")) for h in r.get("http") or [] if h.get("host")})[:20]
    when = time.strftime("%Y-%m-%d", time.gmtime(item.get("started") or 0))
    out = [f"<h1>{escape(r.get('modName') or item.get('file') or '?')}</h1>",
           f"<p><span class='pill {cls}'>{escape(label)}</span></p>",
           f"<p>{escape(_mask(r.get('summary') or ''))}</p>"]
    if reasons:
        out.append("<h3>Findings</h3><ul>" + "".join(f"<li>{escape(_mask(x.get('text', '')))}</li>" for x in reasons[:15]) + "</ul>")
    if hosts:
        out.append("<h3>Contacted</h3><ul>" + "".join(f"<li><code>{escape(h)}</code></li>" for h in hosts) + "</ul>")
    off = r.get("official") or {}
    if off.get("exact"):
        out.append(f"<p>Identical to the official file of {escape(off.get('project', ''))} {escape(off.get('version', ''))} "
                   f"on {escape(off.get('source', ''))}.</p>")
    out.append(f"<p class=muted>SHA-256 <code>{escape(item.get('sha256', ''))}</code><br>Analysed {when} · engine "
               f"{escape(str(r.get('engine', '?')))}. A sandbox run shows what a mod did in a few minutes - "
               f"\"nothing observed\" is not a guarantee.</p>")
    return "".join(out)
