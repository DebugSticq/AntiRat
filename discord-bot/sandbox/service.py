"""Sandbox service: runs (in parallel), result cache, run history and the live view.

Used by the HTTP worker on the host (worker.py) and, when the bot can use Docker itself, directly by the bot.

* Cache: the same file (SHA-256) analysed by the same detection engine within SANDBOX_CACHE_DAYS returns the stored
  report at once instead of another run. Inconclusive runs ("failed") are never reused.
* History: every request (cached or not) is a row in a small SQLite database, with the full report.
* Jars: kept for SANDBOX_KEEP_JARS_DAYS (size-capped) so staff can re-run a file from the dashboard.
* Live: while a run is going, live() returns its phase and the latest events from the game and the sinkhole.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import orchestrator

log = logging.getLogger("antirat.sandbox.service")

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    file TEXT NOT NULL,
    mod_name TEXT,
    verdict TEXT,
    summary TEXT,
    requester TEXT,
    started REAL,
    finished REAL,
    seconds INTEGER,
    engine TEXT,
    minecraft TEXT,
    cached_from TEXT,
    cacheable INTEGER DEFAULT 1,
    report TEXT
);
CREATE INDEX IF NOT EXISTS runs_sha ON runs(sha256);
CREATE INDEX IF NOT EXISTS runs_started ON runs(started);
"""
SAFE_NAME = re.compile(r"[^A-Za-z0-9._ +()-]")


class History:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)
            self.db.commit()

    def add(self, run_id: str, sha: str, report: dict[str, Any], requester: dict[str, Any], started: float,
            finished: float, cached_from: str | None = None) -> None:
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO runs (id, sha256, file, mod_name, verdict, summary, requester, started, finished,"
                " seconds, engine, minecraft, cached_from, cacheable, report) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, sha, report.get("file", ""), report.get("modName", ""), report.get("verdict", ""),
                 report.get("summary", ""), json.dumps(requester or {}), started, finished, int(report.get("seconds", 0)),
                 report.get("engine", orchestrator.ENGINE), report.get("minecraft", ""), cached_from,
                 0 if cached_from or report.get("verdict") == "failed" else 1, json.dumps(report)))
            self.db.commit()

    def cached(self, sha: str, max_age: float) -> sqlite3.Row | None:
        with self.lock:
            return self.db.execute(
                "SELECT * FROM runs WHERE sha256=? AND engine=? AND cacheable=1 AND cached_from IS NULL AND finished>=? "
                "ORDER BY finished DESC LIMIT 1", (sha, orchestrator.ENGINE, time.time() - max_age)).fetchone()

    def forget(self, sha: str) -> int:
        with self.lock:
            n = self.db.execute("UPDATE runs SET cacheable=0 WHERE sha256=?", (sha,)).rowcount
            self.db.commit()
            return n

    def get(self, run_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        return self._row(row, full=True) if row else None

    def list(self, limit: int = 50, offset: int = 0, q: str = "", verdict: str = "") -> dict[str, Any]:
        where, args = [], []
        if q:
            where.append("(file LIKE ? OR mod_name LIKE ? OR sha256 LIKE ? OR requester LIKE ?)")
            like = f"%{q}%"
            args += [like, like, like.lower(), like]
        if verdict:
            where.append("verdict=?")
            args.append(verdict)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM runs{clause}", args).fetchone()[0]
            rows = self.db.execute(f"SELECT * FROM runs{clause} ORDER BY started DESC LIMIT ? OFFSET ?",
                                   args + [max(1, min(200, limit)), max(0, offset)]).fetchall()
        return {"total": total, "items": [self._row(r) for r in rows]}

    def stats(self) -> dict[str, Any]:
        with self.lock:
            rows = self.db.execute("SELECT verdict, COUNT(*) FROM runs WHERE cached_from IS NULL GROUP BY verdict").fetchall()
            cached = self.db.execute("SELECT COUNT(*) FROM runs WHERE cached_from IS NOT NULL").fetchone()[0]
            day = self.db.execute("SELECT COUNT(*) FROM runs WHERE started>=?", (time.time() - 86400,)).fetchone()[0]
            avg = self.db.execute("SELECT AVG(seconds) FROM runs WHERE cached_from IS NULL AND verdict!='failed'").fetchone()[0]
        return {"verdicts": {r[0]: r[1] for r in rows}, "cachedHits": cached, "last24h": day,
                "avgSeconds": round(avg or 0)}

    @staticmethod
    def _row(r: sqlite3.Row, full: bool = False) -> dict[str, Any]:
        d = {k: r[k] for k in r.keys() if k != "report"}
        try:
            d["requester"] = json.loads(d.get("requester") or "{}")
        except ValueError:
            d["requester"] = {}
        if full:
            try:
                d["report"] = json.loads(r["report"] or "{}")
            except ValueError:
                d["report"] = {}
        return d


class SandboxService:
    def __init__(self, state_dir: Path, *, runtime: str = "runsc", max_seconds: int = 120, parallel: int = 1,
                 queue_limit: int = 10, cache_days: float = 30, keep_jar_days: float = 14, keep_jar_mb: int = 2048):
        self.state = Path(state_dir)
        self.history = History(self.state / "history.db")
        self.jars = self.state / "jars"
        self.jars.mkdir(parents=True, exist_ok=True)
        self.runtime = runtime
        self.max_seconds = max_seconds
        self.parallel = max(1, parallel)
        self.queue_limit = queue_limit
        self.cache_age = cache_days * 86400
        self.keep_jar_age = keep_jar_days * 86400
        self.keep_jar_bytes = keep_jar_mb * 1024 * 1024
        self.sem = threading.BoundedSemaphore(self.parallel)
        self.lock = threading.Lock()
        self.live_runs: dict[str, dict[str, Any]] = {}
        self.runs_done = 0

    @staticmethod
    def from_env(state_default: str = "/var/lib/antirat-sandbox") -> "SandboxService":
        def num(name: str, default: float) -> float:
            try:
                return float(os.environ.get(name, "") or default)
            except ValueError:
                return default
        return SandboxService(
            Path(os.environ.get("SANDBOX_STATE_DIR", state_default)),
            runtime=os.environ.get("SANDBOX_RUNTIME", "runsc"),
            max_seconds=max(30, min(600, int(num("SANDBOX_SECONDS", 120)))),
            parallel=max(1, min(8, int(num("SANDBOX_PARALLEL", 1)))),
            queue_limit=int(num("SANDBOX_QUEUE", 10)),
            cache_days=num("SANDBOX_CACHE_DAYS", 30),
            keep_jar_days=num("SANDBOX_KEEP_JARS_DAYS", 14),
            keep_jar_mb=int(num("SANDBOX_KEEP_JARS_MB", 2048)))

    # ------------------------------------------------------------------------------------------ runs
    def waiting(self) -> int:
        with self.lock:
            return sum(1 for r in self.live_runs.values() if r["phase"] == "queued")

    def busy(self) -> bool:
        return self.waiting() >= self.queue_limit

    def run(self, data: bytes, name: str, *, seconds: int | None = None, requester: dict[str, Any] | None = None,
            fresh: bool = False, run_id: str | None = None) -> dict[str, Any]:
        sha = hashlib.sha256(data).hexdigest()
        requester = requester or {}
        display = SAFE_NAME.sub("_", os.path.basename(name or "mod.jar"))[:100] or "mod.jar"
        if not display.lower().endswith(".jar"):
            display += ".jar"
        now = time.time()
        if not fresh and self.cache_age > 0:
            row = self.history.cached(sha, self.cache_age)
            if row is not None:
                report = json.loads(row["report"])
                report["file"] = display
                report["cached"] = {"at": row["finished"], "runId": row["id"]}
                rid = uuid.uuid4().hex[:12]
                report["runId"] = rid
                self.history.add(rid, sha, report, requester, now, now, cached_from=row["id"])
                return report
        rid = run_id or uuid.uuid4().hex[:12]
        jar_path = self.jars / f"{sha}.jar"
        if not jar_path.exists():
            jar_path.write_bytes(data)
        os.utime(jar_path)
        info = {"id": rid, "sha256": sha, "file": display, "requester": requester, "phase": "queued", "queuedAt": now,
                "startedAt": None, "work": None, "fresh": fresh,
                "seconds": min(self.max_seconds, max(30, int(seconds or self.max_seconds)))}
        with self.lock:
            self.live_runs[rid] = info
        started = time.time()
        try:
            with self.sem:
                started = time.time()
                info["startedAt"] = started
                info["phase"] = "preparing"

                def progress(phase: str, work: Path | None) -> None:
                    info["phase"] = phase
                    if work is not None:
                        info["work"] = str(work)
                report = orchestrator.run_sandbox(jar_path, runtime=self.runtime, seconds=info["seconds"], name=display,
                                                  run_id=rid, on_progress=progress)
        except Exception as ex:
            log.exception("run %s failed", rid)
            report = {"file": display, "modName": display, "verdict": "failed", "seconds": int(time.time() - started),
                      "summary": f"The sandbox itself failed: {str(ex)[:300]}", "token": {"read": False, "readBy": [], "sent": []},
                      "game": {"started": False}, "error": str(ex)[:500]}
        finally:
            with self.lock:
                self.live_runs.pop(rid, None)
        report["runId"] = rid
        self.history.add(rid, sha, report, requester, started, time.time())
        self.runs_done += 1
        self.prune()
        return report

    def rerun(self, run_id: str, requester: dict[str, Any]) -> str:
        """Runs a stored file again (fresh) in the background; returns the new run id."""
        old = self.history.get(run_id)
        if not old:
            raise KeyError("unknown run")
        jar = self.jars / f"{old['sha256']}.jar"
        if not jar.is_file():
            raise FileNotFoundError("the file is no longer stored - upload it again")
        if self.busy():
            raise RuntimeError("queue full")
        new_id = uuid.uuid4().hex[:12]
        data = jar.read_bytes()
        threading.Thread(target=self.run, args=(data, old["file"]), kwargs={"requester": requester, "fresh": True,
                         "run_id": new_id}, daemon=True, name=f"rerun-{new_id}").start()
        return new_id

    def forget(self, sha: str) -> int:
        return self.history.forget(sha)

    def prune(self) -> None:
        try:
            files = sorted(self.jars.glob("*.jar"), key=lambda p: p.stat().st_mtime)
            total = sum(p.stat().st_size for p in files)
            now = time.time()
            for p in files:
                if now - p.stat().st_mtime > self.keep_jar_age or total > self.keep_jar_bytes:
                    total -= p.stat().st_size
                    p.unlink(missing_ok=True)
        except OSError:
            pass

    # ------------------------------------------------------------------------------------------ views
    def live(self) -> dict[str, Any]:
        with self.lock:
            runs = [dict(r) for r in self.live_runs.values()]
        out = []
        for r in sorted(runs, key=lambda x: x["queuedAt"]):
            work = r.pop("work", None)
            if work and r["phase"] in ("running", "analysing"):
                try:
                    r["live"] = orchestrator.live_view(Path(work))
                except Exception as ex:
                    r["live"] = {"error": str(ex)[:200]}
            out.append(r)
        return {"runs": out, "parallel": self.parallel, "waiting": sum(1 for r in out if r["phase"] == "queued"),
                "runsDone": self.runs_done, "engine": orchestrator.ENGINE, "time": time.time()}

    def stats(self) -> dict[str, Any]:
        s = self.history.stats()
        s["storedJars"] = len(list(self.jars.glob("*.jar")))
        return s
