"""Queue + rate limit for sandbox runs, and the report model shown in Discord.

The actual isolation lives in ../sandbox/orchestrator.py (Docker, offline network, sinkhole). This module only
schedules one run at a time and turns the orchestrator's JSON into something readable.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from .theme import code

if TYPE_CHECKING:
    from .bot import AntiRatBot

log = logging.getLogger("antirat.sandbox")


@dataclass
class SandboxReport:
    file: str
    mod_name: str
    verdict: str            # malicious | suspicious | nothing | failed
    summary: str
    seconds: int
    token_line: str
    game_line: str
    exfiltration: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    sensitive_files: list[str] = field(default_factory=list)
    processes: list[str] = field(default_factory=list)
    persistence: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def from_json(d: dict[str, Any]) -> "SandboxReport":
        tok = d.get("token", {})
        sent = tok.get("sent", [])
        if sent:
            where = ", ".join(sorted({code(s.get("host", "?")) for s in sent}))
            token_line = f"**Stolen and sent** to {where}"
        elif tok.get("read"):
            by = ", ".join(code(c.split(".")[-1]) for c in tok.get("readBy", [])[:3])
            token_line = "Read by the mod" + (f" ({by})" if by else "") + " - not sent anywhere"
        else:
            token_line = "Not touched"

        exfil = []
        for c in d.get("canariesSent", []):
            exfil.append(f"**{c.get('what', 'secret')}** → {code(c.get('host', '?'))}{_path(c.get('path'))}")
        for s in sent:
            exfil.append(f"**session token** → {code(s.get('host', '?'))}{_path(s.get('path'))}")

        hosts = []
        seen = set()
        for h in d.get("http", []):
            key = (h.get("host"), h.get("path"))
            if key in seen:
                continue
            seen.add(key)
            flag = f" · {h['tag']}" if h.get("tag") else ""
            hosts.append(f"{code(h.get('method', 'GET'))} {code(h.get('host', '?'))}{_path(h.get('path'))}{flag}")
        for name in d.get("dns", []):
            if not any(name == k[0] for k in seen):
                hosts.append(f"{code('DNS')} {code(name)}")
                seen.add((name, None))
        for t in d.get("tcp", []):
            hosts.append(f"{code('TCP')} {code(str(t.get('host')) + ':' + str(t.get('port')))}")

        files = [f"{code(f.get('what', 'file'))} {code(_short(f.get('path', '')))}" for f in d.get("files", [])
                 if f.get("sensitive")]
        procs = [code(_clipcmd(p.get("cmd", ""))) for p in d.get("processes", [])]
        persist = [code(_short(p)) for p in d.get("drops", [])]

        g = d.get("game", {})
        deps = d.get("dependencies", {})
        dep_note = ""
        if deps.get("added"):
            dep_note += "\n-# Added from Modrinth: " + ", ".join(code(x) for x in deps["added"][:5])
        if deps.get("missing"):
            dep_note += "\n-# Could not get: " + ", ".join(code(x) for x in deps["missing"][:5])
        if g.get("reachedTitle") and not g.get("crashDetails"):
            game_line = f"Started normally (title screen after {g.get('bootSeconds', '?')}s" + (
                f", {g['backend']}" if g.get("backend") else "") + ")"
        elif g.get("started"):
            game_line = "Started, did not reach the title screen" + (f": {code(g['crash'][:150])}" if g.get("crash") else "")
        else:
            game_line = "Did not start" + (f": {code(g.get('crash', '')[:200])}" if g.get("crash") else "")
        if g.get("crashDetails"):
            label = "Game crashed:" if g.get("reachedTitle") is False and not d.get("dependencies", {}).get("missing") \
                and "Mod resolution" not in g.get("crash", "") and "Incompatible" not in g.get("crash", "") else "Mod not loaded:"
            game_line = label + "\n" + "\n".join(code(x[:140]) for x in g["crashDetails"][:4])
            if g.get("gl"):
                game_line += f"\n-# Graphics: {g['gl'][:120]}" + (f" · backend {g['backend']}" if g.get("backend") else "")
        if g.get("unsupportedVersion"):
            game_line = f"Not started - the mod is built for Minecraft {code(g['unsupportedVersion'])}"
        elif d.get("minecraft"):
            game_line = f"Minecraft {d['minecraft']} · " + game_line
        game_line += dep_note
        return SandboxReport(
            file=d.get("file", "?"), mod_name=d.get("modName") or d.get("file", "?"), verdict=d.get("verdict", "failed"),
            summary=d.get("summary", ""), seconds=int(d.get("seconds", 0)), token_line=token_line, game_line=game_line,
            exfiltration=exfil, hosts=hosts, sensitive_files=files, processes=procs, persistence=persist, raw=d)


def _path(p: str | None) -> str:
    if not p or p == "/":
        return ""
    return " " + code(p if len(p) <= 60 else p[:57] + "…")


def _short(p: str) -> str:
    p = p.replace("/home/player", "~")
    return p if len(p) <= 80 else "…" + p[-79:]


def _clipcmd(c: str) -> str:
    return c if len(c) <= 120 else c[:117] + "…"


@dataclass
class Job:
    jar: Path
    user_id: int
    display: str
    on_start: Callable[[], Awaitable[None]]
    on_done: Callable[[SandboxReport | None, str | None], Awaitable[None]]


class SandboxManager:
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        self.queue: asyncio.Queue[Job] = asyncio.Queue(maxsize=25)
        self.worker: asyncio.Task | None = None
        self.history: dict[int, deque[float]] = defaultdict(deque)
        self.running: Job | None = None
        self.ready = False
        self.problem = ""

    @property
    def enabled(self) -> bool:
        return self.bot.cfg.sandbox_enabled and self.ready

    @property
    def remote(self) -> bool:
        return bool(self.bot.cfg.sandbox_url)

    def _headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        import hashlib
        import hmac
        ts = str(int(time.time()))
        msg = f"{method} {path} {ts} {hashlib.sha256(body).hexdigest()}".encode()
        sig = hmac.new(self.bot.cfg.sandbox_secret.encode(), msg, hashlib.sha256).hexdigest()
        return {"X-AntiRat-Time": ts, "X-AntiRat-Auth": sig}

    async def _remote_health(self) -> tuple[bool, str]:
        import aiohttp
        session = self.bot.http_session
        assert session is not None
        try:
            async with session.get(self.bot.cfg.sandbox_url + "/health", headers=self._headers("GET", "/health", b""),
                                   timeout=aiohttp.ClientTimeout(total=30)) as r:
                data = await r.json(content_type=None)
                return bool(data.get("ok")), f"worker {self.bot.cfg.sandbox_url}: {data.get('detail') or data.get('error')}"
        except Exception as ex:
            return False, f"worker {self.bot.cfg.sandbox_url} not reachable: {ex}"

    async def _remote_run(self, jar: Path, name: str) -> dict[str, Any]:
        import aiohttp
        from urllib.parse import quote
        session = self.bot.http_session
        assert session is not None
        body = jar.read_bytes()
        url = f"{self.bot.cfg.sandbox_url}/run?seconds={self.bot.cfg.sandbox_seconds}&name={quote(name)}"
        async with session.post(url, data=body, headers=self._headers("POST", "/run", body) |
                                {"Content-Type": "application/java-archive"},
                                timeout=aiohttp.ClientTimeout(total=self.bot.cfg.sandbox_seconds + 600)) as r:
            data = await r.json(content_type=None)
            if r.status != 200:
                raise RuntimeError(data.get("error") or f"worker answered HTTP {r.status}")
            return data

    async def start(self) -> None:
        if not self.bot.cfg.sandbox_enabled:
            return
        if self.remote:
            if len(self.bot.cfg.sandbox_secret) < 32:
                ok, why = False, "SANDBOX_SECRET missing or shorter than 32 characters"
            else:
                ok, why = await self._remote_health()
        else:
            try:
                from sandbox import orchestrator  # noqa: F401  (../sandbox, next to bot.py)
                ok, why = await asyncio.to_thread(orchestrator.preflight, self.bot.cfg.sandbox_runtime)
            except Exception as ex:  # pragma: no cover - depends on the host
                ok, why = False, str(ex)
        self.ready, self.problem = ok, why
        if ok:
            self._ensure_worker()
            log.info("Sandbox ready (%s)", why)
        else:
            log.error("Sandbox disabled: %s", why)

    def _ensure_worker(self) -> None:
        if self.worker is None or self.worker.done():
            self.worker = asyncio.create_task(self._work(), name="sandbox-worker")

    async def recheck(self) -> tuple[bool, str]:
        """Periodic health check: re-enables the sandbox when the worker comes back (no bot restart needed)."""
        if not self.bot.cfg.sandbox_enabled:
            return False, "disabled in .env"
        if self.remote:
            ok, why = await self._remote_health()
        else:
            try:
                from sandbox import orchestrator
                ok, why = await asyncio.to_thread(orchestrator.preflight, self.bot.cfg.sandbox_runtime)
            except Exception as ex:
                ok, why = False, str(ex)
        if ok and not self.ready:
            log.info("Sandbox is back (%s)", why)
        if not ok and self.ready:
            log.warning("Sandbox went away: %s", why)
        self.ready, self.problem = ok, why
        if ok:
            self._ensure_worker()
        return ok, why

    async def stop(self) -> None:
        if self.worker:
            self.worker.cancel()

    def allowed(self, user_id: int, staff: bool) -> tuple[bool, int]:
        """(allowed, seconds until next slot). Staff is not rate limited."""
        if staff:
            return True, 0
        h = self.history[user_id]
        now = time.monotonic()
        while h and now - h[0] > 3600:
            h.popleft()
        if len(h) >= self.bot.cfg.sandbox_per_user_hour:
            return False, int(3600 - (now - h[0]))
        return True, 0

    def position(self) -> int:
        return self.queue.qsize() + (1 if self.running else 0)

    async def submit(self, job: Job, staff: bool) -> int:
        self.history[job.user_id].append(time.monotonic())
        self.queue.put_nowait(job)
        return self.position()

    async def _run(self, job: "Job") -> dict[str, Any]:
        name = job.display if job.display.lower().endswith(".jar") else job.display + ".jar"
        if self.remote:
            return await self._remote_run(job.jar, name)
        from sandbox import orchestrator
        return await asyncio.to_thread(orchestrator.run_sandbox, job.jar, runtime=self.bot.cfg.sandbox_runtime,
                                       seconds=self.bot.cfg.sandbox_seconds, name=name)

    async def _work(self) -> None:
        while True:
            job = await self.queue.get()
            self.running = job
            try:
                await job.on_start()
                data = await self._run(job)
                self.bot.store.incr("stats", "sandbox")
                await job.on_done(SandboxReport.from_json(data), None)
            except asyncio.CancelledError:
                raise
            except Exception as ex:
                log.exception("sandbox run failed")
                try:
                    await job.on_done(None, str(ex))
                except Exception:
                    log.exception("sandbox callback failed")
            finally:
                self.running = None
                self.queue.task_done()
