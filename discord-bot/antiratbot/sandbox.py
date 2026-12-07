"""Queue + rate limit for sandbox runs, and the report model shown in Discord.

The actual isolation lives in ../sandbox/ (Docker, offline network, sinkhole), either on the host worker
(SANDBOX_URL) or in this process. This module keeps the queue (persistent across restarts, several runs in
parallel), talks to the worker and turns its JSON into something readable. The admin dashboard reads live runs,
history and reports through it.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import shutil
import time
import uuid
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlencode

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
    probes: list[str] = field(default_factory=list)
    timeline: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    cached_at: float | None = None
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
        started = {p.get("cmd") for p in d.get("processes", [])}
        procs += [code(_clipcmd(p.get("cmd", ""))) + " · tried (failed)" for p in d.get("execs", []) if p.get("cmd") not in started]
        if d.get("stage2"):
            procs.insert(0, "**ran code it downloaded** (sandbox marker)")
        probes, seen_what = [], set()
        for pr in d.get("probes", []):
            if pr.get("what") in seen_what:
                continue
            seen_what.add(pr.get("what"))
            probes.append(f"{code(pr.get('what', '?'))} {code(_short(pr.get('path', '')))}" + (" · found" if pr.get("found") else " · missing"))
        timeline = []
        for ev in d.get("timeline", []):
            if ev.get("level") in ("bad", "warn") or ev.get("kind") == "game":
                mark = {"bad": "🔴", "warn": "🟡"}.get(ev.get("level"), "⚪")
                timeline.append(f"`{ev.get('t', 0):>6.1f}s` {mark} {ev.get('text', '')[:110]}")
        persist = [code(_short(p)) for p in d.get("drops", [])]

        g = d.get("game", {})
        deps = d.get("dependencies", {})
        dep_note = ""
        if deps.get("added"):
            dep_note += "\n-# Added from Modrinth: " + ", ".join(code(x) for x in deps["added"][:5])
        if deps.get("missing"):
            dep_note += "\n-# Could not get: " + ", ".join(code(x) for x in deps["missing"][:5])
        if g.get("worldJoined") and not g.get("crashDetails"):
            joined = f"joined the server {code(g['multiplayer'])}" if g.get("multiplayer") else "joined a world"
            game_line = f"Started normally and {joined} after {g.get('worldAt', '?')}s" + (
                f" ({g['backend']})" if g.get("backend") else "") + f" · observed {g.get('observedSeconds') or '?'}s in-game"
        elif g.get("reachedTitle") and not g.get("crashDetails"):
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
        if g.get("unsupportedLoader"):
            game_line = f"Not started - {g['unsupportedLoader']} mods can't run in this sandbox (Fabric only)"
        elif g.get("unsupportedVersion"):
            game_line = f"Not started - the mod is built for Minecraft {code(g['unsupportedVersion'])}"
        elif d.get("minecraft"):
            game_line = f"Minecraft {d['minecraft']} · " + game_line
        game_line += dep_note
        extra = extra_lines(d)
        return SandboxReport(
            file=d.get("file", "?"), mod_name=d.get("modName") or d.get("file", "?"), verdict=d.get("verdict", "failed"),
            summary=d.get("summary", ""), seconds=int(d.get("seconds", 0)), token_line=token_line, game_line=game_line,
            exfiltration=exfil, hosts=hosts, sensitive_files=files, processes=procs, persistence=persist,
            probes=probes, timeline=timeline, extra=extra, cached_at=(d.get("cached") or {}).get("at"), raw=d)


def extra_lines(d: dict[str, Any]) -> list[str]:
    """Official-file match, code family, second run and runtime-decoded addresses (one line each)."""
    out = []
    off = d.get("official") or {}
    if off:
        name = f"{off.get('project', '?')} {off.get('version', '')}".strip()
        link = f"[{name}]({off['url']})" if str(off.get("url", "")).startswith("https://") else name
        c = (off.get("diff") or {}).get("counts") or {}
        if off.get("exact"):
            out.append(f"Identical to the official file of {link} ({off.get('source')})")
        elif c.get("added") or c.get("changed"):
            out.append(f"**Differs from official** {link}: {c.get('added', 0)} added, {c.get('changed', 0)} changed classes")
        else:
            out.append(f"Same classes as the official {link}")
    fam = d.get("family") or {}
    if fam:
        out.append(f"Shares **{int(fam.get('similarity', 0) * 100)}%** of its code with {code(str(fam.get('file', '?'))[:60])} "
                   f"({fam.get('verdict', '?')})")
    hidden = [x for x in d.get("decoded") or [] if x.get("hidden")]
    if hidden:
        out.append(f"Decrypted {len(hidden)} hidden address(es) at runtime: " +
                   ", ".join(code(str(x.get("host") or x.get("value", "?"))[:50]) for x in hidden[:3]))
    for key, label in (("secondRun", "Second run"), ("firstRun", "First run")):
        if d.get(key):
            out.append(f"{label} ({d[key].get('variant', '')}): {d[key].get('verdict', '?')}")
    if d.get("retried"):
        out.append("Restarted once after a sandbox problem")
    if ((d.get("game") or {}).get("runner") or {}).get("stoppedEarly"):
        out.append("Stopped early - the verdict was already clear")
    elif (d.get("game") or {}).get("quietStop"):
        out.append(f"Stopped after {int(d['game']['quietStop'])} s in the world - the mod did nothing at all")
    same = d.get("sameCode") or {}
    if same.get("file"):
        out.append(f"Same code as {code(str(same['file'])[:60])} - only renamed or repacked, result reused")
    return out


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
    """A queued run. Only plain data, so the queue survives a bot restart; the Discord side is addressed by ids."""
    id: str
    jar: str
    user_id: int
    display: str
    channel_id: int | None = None
    status_id: int | None = None
    reply_to_id: int | None = None
    guild_id: int | None = None
    requester: dict[str, Any] = field(default_factory=dict)
    fresh: bool = False
    queued_at: float = field(default_factory=time.time)
    started_at: float | None = None
    priority: int = 0   # higher runs first (static scan score; explicit requests in between)


class JobHandler(Protocol):
    async def job_started(self, job: Job) -> None: ...
    async def job_done(self, job: Job, report: SandboxReport | None, error: str | None) -> None: ...


class SandboxManager:
    def __init__(self, bot: "AntiRatBot"):
        self.bot = bot
        self.pending: list[Job] = []
        self.running: dict[str, Job] = {}
        self.cond = asyncio.Condition()
        self.workers: list[asyncio.Task] = []
        self.history: dict[int, deque[float]] = defaultdict(deque)
        self.handler: JobHandler | None = None
        self.ready = False
        self.problem = ""
        self.parallel = max(1, bot.cfg.sandbox_parallel)
        self.health: dict[str, Any] = {}
        self.dir = bot.cfg.data_dir / "sandbox-queue"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state_file = bot.cfg.data_dir / "sandbox-queue.json"
        self.service = None  # local mode: sandbox.service.SandboxService
        self.durations: deque[float] = deque(maxlen=20)  # seconds of recent real (not cached) runs, for the ETA

    @property
    def enabled(self) -> bool:
        return self.bot.cfg.sandbox_enabled and self.ready

    @property
    def remote(self) -> bool:
        return bool(self.bot.cfg.sandbox_url)

    # ----------------------------------------------------------------------------- worker protocol
    def _headers(self, method: str, target: str, body: bytes) -> dict[str, str]:
        ts = str(int(time.time()))
        nonce = uuid.uuid4().hex
        msg = f"{method} {target} {ts} {nonce} {hashlib.sha256(body).hexdigest()}".encode()
        sig = hmac.new(self.bot.cfg.sandbox_secret.encode(), msg, hashlib.sha256).hexdigest()
        return {"X-AntiRat-Time": ts, "X-AntiRat-Nonce": nonce, "X-AntiRat-Auth": sig}

    async def _call(self, method: str, path: str, params: dict[str, Any] | None = None, body: bytes = b"",
                    timeout: float = 30) -> tuple[int, dict[str, Any]]:
        """Signed request to the host worker. The signature covers the exact path and query sent."""
        import aiohttp
        from yarl import URL
        session = self.bot.http_session
        assert session is not None
        target = path + ("?" + urlencode({k: v for k, v in (params or {}).items() if v is not None}) if params else "")
        headers = self._headers(method, target, body)
        if body:
            headers["Content-Type"] = "application/java-archive"
        url = URL(self.bot.cfg.sandbox_url + target, encoded=True)
        async with session.request(method, url, data=body or None, headers=headers,
                                   timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            try:
                data = await r.json(content_type=None)
            except Exception:
                data = {"error": f"HTTP {r.status}"}
            return r.status, data if isinstance(data, dict) else {"data": data}

    async def _call_raw(self, path: str, params: dict[str, Any], timeout: float = 15) -> tuple[int, bytes]:
        """Signed GET that returns raw bytes (the game screen picture)."""
        import aiohttp
        from yarl import URL
        session = self.bot.http_session
        assert session is not None
        target = path + "?" + urlencode({k: v for k, v in params.items() if v is not None})
        url = URL(self.bot.cfg.sandbox_url + target, encoded=True)
        async with session.get(url, headers=self._headers("GET", target, b""), timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            return r.status, await r.read() if r.status == 200 else b""

    async def _local_service(self):
        if self.service is None:
            from sandbox.service import SandboxService  # ../sandbox, next to bot.py
            self.service = SandboxService(self.bot.cfg.data_dir / "sandbox-state", runtime=self.bot.cfg.sandbox_runtime,
                                          max_seconds=self.bot.cfg.sandbox_seconds, parallel=self.parallel)
        return self.service

    async def check(self) -> tuple[bool, str]:
        if self.remote:
            if len(self.bot.cfg.sandbox_secret) < 32:
                return False, "SANDBOX_SECRET missing or shorter than 32 characters"
            try:
                status, data = await self._call("GET", "/health")
            except Exception as ex:
                return False, f"worker {self.bot.cfg.sandbox_url} not reachable: {ex}"
            self.health = data
            if data.get("parallel"):
                self.parallel = max(1, int(data["parallel"]))
            return bool(data.get("ok")), f"worker {self.bot.cfg.sandbox_url}: {data.get('detail') or data.get('error')}"
        try:
            from sandbox import orchestrator
            svc = await self._local_service()
            ok, why = await asyncio.to_thread(orchestrator.preflight, self.bot.cfg.sandbox_runtime)
            self.health = {"ok": ok, "detail": why, "parallel": svc.parallel, "engine": orchestrator.ENGINE,
                           "stats": await asyncio.to_thread(svc.stats)}
            return ok, why
        except Exception as ex:  # pragma: no cover - depends on the host
            return False, str(ex)

    # ------------------------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        if not self.bot.cfg.sandbox_enabled:
            return
        self.ready, self.problem = await self.check()
        self._load_queue()
        if self.ready:
            self._ensure_workers()
            log.info("Sandbox ready (%s), %d parallel, %d job(s) restored", self.problem, self.parallel, len(self.pending))
        else:
            log.error("Sandbox disabled: %s", self.problem)

    def _ensure_workers(self) -> None:
        self.workers = [w for w in self.workers if not w.done()]
        while len(self.workers) < self.parallel:
            self.workers.append(asyncio.create_task(self._work(), name=f"sandbox-worker-{len(self.workers)}"))

    async def recheck(self) -> tuple[bool, str]:
        """Periodic health check: re-enables the sandbox when the worker comes back (no bot restart needed)."""
        if not self.bot.cfg.sandbox_enabled:
            return False, "disabled in .env"
        ok, why = await self.check()
        if ok and not self.ready:
            log.info("Sandbox is back (%s)", why)
        if not ok and self.ready:
            log.warning("Sandbox went away: %s", why)
        self.ready, self.problem = ok, why
        if ok:
            self._ensure_workers()
            async with self.cond:
                self.cond.notify_all()
        return ok, why

    async def stop(self) -> None:
        self._save_queue()
        for w in self.workers:
            w.cancel()

    # --------------------------------------------------------------------------------------- queue
    def _save_queue(self) -> None:
        jobs = [asdict(j) for j in list(self.running.values()) + self.pending]
        try:
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(jobs, indent=1), encoding="utf-8")
            os.replace(tmp, self.state_file)
        except OSError as ex:
            log.warning("Could not save the sandbox queue: %s", ex)

    def _load_queue(self) -> None:
        try:
            jobs = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        known = {j.id for j in self.pending}
        for d in jobs:
            try:
                job = Job(**{k: v for k, v in d.items() if k in Job.__dataclass_fields__})
            except TypeError:
                continue
            if job.id not in known and Path(job.jar).is_file():
                job.started_at = None  # was interrupted: run again
                self.pending.append(job)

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
        return len(self.pending) + len(self.running)

    def avg_run(self) -> float:
        if self.durations:
            return sum(self.durations) / len(self.durations)
        avg = ((self.health.get("stats") or {}).get("avgSeconds") if isinstance(self.health, dict) else None)
        return float(avg or 210)

    def eta(self, job_id: str | None = None, priority: int = 0) -> int:
        """Rough seconds until a job (or a new job with this priority) is finished."""
        avg = self.avg_run()
        if job_id is not None:
            job = next((j for j in self.pending if j.id == job_id), None)
            if job is None:
                return int(avg)
            priority = job.priority
            ahead = [j for j in self.pending if (j.priority, -j.queued_at) > (job.priority, -job.queued_at)]
        else:
            ahead = [j for j in self.pending if j.priority >= priority]
        # running jobs are about half done on average
        slots = max(1, self.parallel)
        busy = len(self.running) * 0.5
        return int(avg * (1 + (len(ahead) + busy) / slots))

    async def submit(self, path: Path, user_id: int, display: str, *, channel_id: int | None = None,
                     status_id: int | None = None, reply_to_id: int | None = None, guild_id: int | None = None,
                     requester: dict[str, Any] | None = None, fresh: bool = False, priority: int = 0) -> Job:
        job_id = uuid.uuid4().hex[:12]
        copy = self.dir / f"{job_id}.jar"
        await asyncio.to_thread(shutil.copyfile, path, copy)  # uploads/ is cleaned after 2 h, the queue may be longer
        requester = dict(requester or {})
        requester["jobId"] = job_id  # lets the bot find this run in the worker's live view (progress bar)
        job = Job(job_id, str(copy), user_id, display, channel_id, status_id, reply_to_id, guild_id, requester, fresh,
                  priority=max(0, min(1000, int(priority))))
        self.history[user_id].append(time.monotonic())
        async with self.cond:
            self.pending.append(job)
            self._save_queue()
            self.cond.notify()
        return job

    def set_status_message(self, job_id: str, status_id: int) -> None:
        for j in self.pending + list(self.running.values()):
            if j.id == job_id:
                j.status_id = status_id
        self._save_queue()

    async def cancel(self, job_id: str) -> Job | None:
        async with self.cond:
            for j in self.pending:
                if j.id == job_id:
                    self.pending.remove(j)
                    self._save_queue()
                    Path(j.jar).unlink(missing_ok=True)
                    return j
        return None

    async def _run(self, job: Job) -> dict[str, Any]:
        name = job.display if job.display.lower().endswith(".jar") else job.display + ".jar"
        data = await asyncio.to_thread(Path(job.jar).read_bytes)
        if self.remote:
            status, rep = await self._call("POST", "/run", {"seconds": self.bot.cfg.sandbox_seconds, "name": name,
                                                            "fresh": "1" if job.fresh else None,
                                                            "requester": json.dumps(job.requester)},
                                           body=data, timeout=self.bot.cfg.sandbox_seconds + 900)
            if status != 200:
                raise RuntimeError(rep.get("error") or f"worker answered HTTP {status}")
            return rep
        svc = await self._local_service()
        return await asyncio.to_thread(svc.run, data, name, seconds=self.bot.cfg.sandbox_seconds,
                                       requester=job.requester, fresh=job.fresh)

    async def _work(self) -> None:
        while True:
            async with self.cond:
                await self.cond.wait_for(lambda: bool(self.pending) and self.ready)
                # most dangerous first; same priority: first come, first served
                job = max(self.pending, key=lambda j: (j.priority, -j.queued_at))
                self.pending.remove(job)
                job.started_at = time.time()
                self.running[job.id] = job
                self._save_queue()
            try:
                if self.handler:
                    await self.handler.job_started(job)
                data = await self._run(job)
                self.bot.store.incr("stats", "sandbox")
                if not data.get("cached") and data.get("verdict") != "failed":
                    self.durations.append(time.time() - job.started_at)
                if self.handler:
                    await self.handler.job_done(job, SandboxReport.from_json(data), None)
            except asyncio.CancelledError:
                raise
            except Exception as ex:
                log.exception("sandbox run failed")
                try:
                    if self.handler:
                        await self.handler.job_done(job, None, str(ex))
                except Exception:
                    log.exception("sandbox callback failed")
            finally:
                self.running.pop(job.id, None)
                Path(job.jar).unlink(missing_ok=True)
                self._save_queue()

    # ------------------------------------------------------------------------------ dashboard API
    def queue_view(self) -> list[dict[str, Any]]:
        out = []
        for state, jobs in (("running", list(self.running.values())), ("waiting", list(self.pending))):
            for j in jobs:
                out.append({"id": j.id, "state": state, "display": j.display, "user": j.requester.get("user", ""),
                            "userId": j.user_id, "guild": j.requester.get("guild", ""), "source": j.requester.get("source", ""),
                            "queuedAt": j.queued_at, "startedAt": j.started_at})
        return out

    async def live(self) -> dict[str, Any]:
        if self.remote:
            status, data = await self._call("GET", "/live", timeout=15)
            if status != 200:
                raise RuntimeError(data.get("error") or f"HTTP {status}")
        else:
            data = await asyncio.to_thread((await self._local_service()).live)
        data["queue"] = self.queue_view()
        return data

    async def history_list(self, limit: int, offset: int, q: str, verdict: str, host: str = "", tech: str = "",
                           since: int = 0, until: int = 0) -> dict[str, Any]:
        if self.remote:
            status, data = await self._call("GET", "/history", {"limit": limit, "offset": offset, "q": q or None,
                                                                "verdict": verdict or None, "host": host or None,
                                                                "tech": tech or None, "since": since or None,
                                                                "until": until or None})
            return data
        svc = await self._local_service()
        return await asyncio.to_thread(svc.history.list, limit, offset, q, verdict, host, tech, since, until)

    async def screen(self, run_id: str) -> bytes | None:
        if self.remote:
            status, data = await self._call_raw("/screen", {"run": run_id})
            return data if status == 200 and data.startswith(b"\x89PNG") else None
        svc = await self._local_service()
        return await asyncio.to_thread(svc.screen, run_id)

    async def endpoints(self, host: str) -> dict[str, Any]:
        """All paths sandboxed mods used on a host (from the run history)."""
        if self.remote:
            status, data = await self._call("GET", "/endpoints", {"host": host}, timeout=30)
            if status != 200:
                raise RuntimeError(data.get("error") or f"HTTP {status}")
            return data
        svc = await self._local_service()
        return await asyncio.to_thread(svc.history.endpoints, host)

    async def stats(self) -> dict[str, Any]:
        if self.remote:
            status, data = await self._call("GET", "/stats", timeout=20)
            if status != 200:
                raise RuntimeError(data.get("error") or f"HTTP {status}")
            return data
        svc = await self._local_service()
        return await asyncio.to_thread(svc.dashboard, 30)

    async def report(self, run_id: str) -> dict[str, Any] | None:
        if self.remote:
            status, data = await self._call("GET", "/report", {"id": run_id})
            return data if status == 200 else None
        svc = await self._local_service()
        return await asyncio.to_thread(svc.history.get, run_id)

    async def rerun(self, run_id: str, requester: dict[str, Any]) -> str:
        if self.remote:
            status, data = await self._call("POST", "/rerun", {"id": run_id, "requester": json.dumps(requester)})
            if status != 200:
                raise RuntimeError(data.get("error") or f"HTTP {status}")
            return str(data.get("runId"))
        svc = await self._local_service()
        return await asyncio.to_thread(svc.rerun, run_id, requester)

    async def forget(self, sha: str) -> int:
        if self.remote:
            status, data = await self._call("POST", "/forget", {"sha": sha})
            return int(data.get("forgotten", 0))
        svc = await self._local_service()
        return await asyncio.to_thread(svc.forget, sha)
