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
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import threading
import time
import uuid
import zlib
from pathlib import Path
from typing import Any

from . import orchestrator, staticscan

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
CREATE TABLE IF NOT EXISTS families (
    run_id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    file TEXT,
    verdict TEXT,
    started REAL,
    features BLOB
);
CREATE INDEX IF NOT EXISTS runs_started ON runs(started);
"""
SAFE_NAME = re.compile(r"[^A-Za-z0-9._ +()-]")


def _host(url: str) -> str:
    m = re.match(r"^[a-z]+://([^/:?#]+)", str(url), re.I)
    return m.group(1).lower() if m else ""


def _path(url: str) -> str:
    m = re.match(r"^[a-z]+://[^/?#]+(/[^#]*)?", str(url), re.I)
    return (m.group(1) or "/") if m else "/"


def auto_parallel(wanted: int) -> int:
    """SANDBOX_PARALLEL, or (0 / unset) as many runs as the host can carry: a run uses about 2 CPU cores and
    3-4.5 GB of memory."""
    if wanted > 0:
        return max(1, min(8, wanted))
    cpus = os.cpu_count() or 2
    try:
        mem_gb = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
    except (ValueError, OSError, AttributeError):
        mem_gb = 8
    return max(1, min(4, cpus // 2, int((mem_gb - 2) // 4.5)))


class History:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(runs)")}
            if "code_hash" not in cols:  # added later: same code in a renamed/re-zipped jar
                self.db.execute("ALTER TABLE runs ADD COLUMN code_hash TEXT")
            self.db.execute("CREATE INDEX IF NOT EXISTS runs_code ON runs(code_hash)")
            self.db.commit()

    def add(self, run_id: str, sha: str, report: dict[str, Any], requester: dict[str, Any], started: float,
            finished: float, cached_from: str | None = None, code_hash: str = "") -> None:
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO runs (id, sha256, file, mod_name, verdict, summary, requester, started, finished,"
                " seconds, engine, minecraft, cached_from, cacheable, report, code_hash)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, sha, report.get("file", ""), report.get("modName", ""), report.get("verdict", ""),
                 report.get("summary", ""), json.dumps(requester or {}), started, finished, int(report.get("seconds", 0)),
                 report.get("engine", orchestrator.ENGINE), report.get("minecraft", ""), cached_from,
                 0 if cached_from or report.get("verdict") == "failed" else 1, json.dumps(report), code_hash or None))
            self.db.commit()

    def cached(self, sha: str, max_age: float) -> sqlite3.Row | None:
        with self.lock:
            return self.db.execute(
                "SELECT * FROM runs WHERE sha256=? AND engine=? AND cacheable=1 AND cached_from IS NULL AND finished>=? "
                "ORDER BY finished DESC LIMIT 1", (sha, orchestrator.ENGINE, time.time() - max_age)).fetchone()

    def cached_code(self, code: str, max_age: float) -> sqlite3.Row | None:
        """A finished run of a jar with exactly the same code (other file name / zip / metadata)."""
        if not code:
            return None
        with self.lock:
            return self.db.execute(
                "SELECT * FROM runs WHERE code_hash=? AND engine=? AND cacheable=1 AND cached_from IS NULL AND finished>=? "
                "ORDER BY finished DESC LIMIT 1", (code, orchestrator.ENGINE, time.time() - max_age)).fetchone()

    def forget(self, sha: str) -> int:
        with self.lock:
            n = self.db.execute("UPDATE runs SET cacheable=0 WHERE sha256=?", (sha,)).rowcount
            self.db.commit()
            return n

    def get(self, run_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        return self._row(row, full=True) if row else None

    def list(self, limit: int = 50, offset: int = 0, q: str = "", verdict: str = "", host: str = "", tech: str = "",
             since: float = 0, until: float = 0) -> dict[str, Any]:
        where, args = [], []
        if host:  # any report that mentions the host (network, DNS, theft targets)
            where.append("report LIKE ?")
            args.append(f'%"{host.replace("%", "").replace(chr(34), "")}%')
        if tech:
            where.append("summary LIKE ?")
            args.append(f"%{tech.replace('%', '')}%")
        if since:
            where.append("started>=?")
            args.append(since)
        if until:
            where.append("started<=?")
            args.append(until)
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

    def endpoints(self, host: str, limit: int = 3000) -> dict[str, Any]:
        """Every URL path that sandboxed mods used on a host (or its subdomains), with methods, counts and runs.
        Only from our own runs - nothing is sent to the host."""
        host = re.sub(r"[^a-z0-9.\-]", "", host.lower().strip().strip("."))[:120]
        if not host:
            return {"host": "", "paths": [], "runs": 0}
        with self.lock:
            rows = self.db.execute("SELECT id, file, verdict, started, report FROM runs WHERE cached_from IS NULL AND "
                                   "report LIKE ? ORDER BY started DESC LIMIT ?", (f"%{host}%", limit)).fetchall()
        paths: dict[tuple[str, str], dict[str, Any]] = {}
        runs = set()
        for row in rows:
            try:
                rep = json.loads(row["report"])
            except ValueError:
                continue
            seen = [(x.get("host", ""), x.get("method") or "GET", x.get("path") or "/", x.get("tag", ""))
                    for x in rep.get("http") or []]
            seen += [(_host(d.get("value", "")), "decoded", _path(d.get("value", "")), d.get("kind", ""))
                     for d in rep.get("decoded") or []]
            for h, method, path, tag in seen:
                h = (h or "").lower()
                if h != host and not h.endswith("." + host):
                    continue
                path = re.sub(r"(/api/webhooks/\d+/)[^/?#\s]+", r"\1…", str(path))[:300]   # webhook tokens masked
                path = re.sub(r"(/bot\d+:)[A-Za-z0-9_-]+", r"\1…", path)
                key = (h, path.split("?")[0])
                e = paths.setdefault(key, {"host": h, "path": key[1], "methods": set(), "count": 0, "tags": set(),
                                           "queries": set(), "runs": [], "first": row["started"], "last": row["started"]})
                e["methods"].add(method)
                e["count"] += 1
                if tag:
                    e["tags"].add(tag)
                if "?" in path and len(e["queries"]) < 5:
                    e["queries"].add(path.split("?", 1)[1][:200])
                if len(e["runs"]) < 8 and row["id"] not in [r["id"] for r in e["runs"]]:
                    e["runs"].append({"id": row["id"], "file": row["file"], "verdict": row["verdict"]})
                e["first"] = min(e["first"], row["started"])
                e["last"] = max(e["last"], row["started"])
                runs.add(row["id"])
        out = sorted(paths.values(), key=lambda e: (-e["count"], e["host"], e["path"]))
        for e in out:
            e["methods"], e["tags"], e["queries"] = sorted(e["methods"]), sorted(e["tags"]), sorted(e["queries"])
        return {"host": host, "paths": out[:500], "runs": len(runs)}

    def stats(self) -> dict[str, Any]:
        with self.lock:
            rows = self.db.execute("SELECT verdict, COUNT(*) FROM runs WHERE cached_from IS NULL GROUP BY verdict").fetchall()
            cached = self.db.execute("SELECT COUNT(*) FROM runs WHERE cached_from IS NOT NULL").fetchone()[0]
            day = self.db.execute("SELECT COUNT(*) FROM runs WHERE started>=?", (time.time() - 86400,)).fetchone()[0]
            avg = self.db.execute("SELECT AVG(seconds) FROM runs WHERE cached_from IS NULL AND verdict!='failed'").fetchone()[0]
        return {"verdicts": {r[0]: r[1] for r in rows}, "cachedHits": cached, "last24h": day,
                "avgSeconds": round(avg or 0)}

    def add_family(self, run_id: str, sha: str, file: str, verdict: str, started: float, features: list[str]) -> None:
        blob = zlib.compress(" ".join(features).encode(), 6)
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO families VALUES (?,?,?,?,?,?)", (run_id, sha, file, verdict, started, blob))
            self.db.commit()

    def families(self, limit: int = 3000) -> list[tuple[sqlite3.Row, list[str]]]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM families ORDER BY started DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            try:
                out.append((r, zlib.decompress(r["features"]).decode().split()))
            except (zlib.error, TypeError):
                continue
        return out

    def recent(self, days: int = 30, limit: int = 3000) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute("SELECT * FROM runs WHERE started>=? ORDER BY started DESC LIMIT ?",
                                   (time.time() - days * 86400, limit)).fetchall()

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
        self.retry = os.environ.get("SANDBOX_RETRY", "1") == "1"
        self.second_run = os.environ.get("SANDBOX_SECOND_RUN", "1") == "1"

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
            parallel=auto_parallel(int(num("SANDBOX_PARALLEL", 0))),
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
                report["sha256"] = sha
                self.history.add(rid, sha, report, requester, now, now, cached_from=row["id"])
                return report
        code = orchestrator.code_hash(io.BytesIO(data))  # type: ignore[arg-type]
        if not fresh and self.cache_age > 0 and code:
            row = self.history.cached_code(code, self.cache_age)
            if row is not None and row["sha256"] != sha:
                report = json.loads(row["report"])
                report["file"] = display
                report["cached"] = {"at": row["finished"], "runId": row["id"]}
                report["sameCode"] = {"file": row["file"], "sha256": row["sha256"], "runId": row["id"]}
                note = (f"Same code as {row['file']} (analysed {time.strftime('%Y-%m-%d', time.gmtime(row['finished']))}) "
                        f"- only renamed or repacked, so that result is reused")
                report["reasons"] = [{"level": "info", "weight": 0, "text": note}] + list(report.get("reasons") or [])
                rid = uuid.uuid4().hex[:12]
                report["runId"] = rid
                report["sha256"] = sha
                self.history.add(rid, sha, report, requester, now, now, cached_from=row["id"], code_hash=code)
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
            report = self._attempt(jar_path, display, rid, info)
            # a sandbox hiccup (Docker, boot timeout) is not the mod's fault: try once more (without the AOT cache,
            # in case that was the problem)
            if self.retry and boot_failure(report):
                info.update(phase="queued", note="second attempt after a start problem")
                first = report
                report = self._attempt(jar_path, display, rid, info, aot=False)
                report["retried"] = {"verdict": first.get("verdict"), "summary": first.get("summary", "")[:300]}
            testsuite = str((requester or {}).get("name", "")) == "testsuite"
            fingerprint = staticscan.fingerprint(jar_path)
            match_family(self, report, sha, fingerprint)
            # nothing (or little) seen but signs of waiting/hiding: run again under other conditions
            if self.second_run and needs_second_run(report):
                variant = {"clock_days": 35, "multiplayer": not bool((report.get("game") or {}).get("multiplayer"))}
                info.update(phase="queued", note="second run: clock +35 days" + (", server join" if variant["multiplayer"] else ""))
                second = self._attempt(jar_path, display, rid, info, seconds=min(600, info["seconds"] + 60), **variant)
                report = merge_runs(report, second, variant)
            if report.get("verdict") in ("malicious", "suspicious") and fingerprint and not testsuite:
                self.history.add_family(rid, sha, display, report["verdict"], started, fingerprint)
        finally:
            with self.lock:
                self.live_runs.pop(rid, None)
        report["runId"] = rid
        report["sha256"] = sha
        self.history.add(rid, sha, report, requester, started, time.time(), code_hash=code)
        self.runs_done += 1
        self.prune()
        return report

    def _attempt(self, jar_path: Path, display: str, rid: str, info: dict[str, Any], seconds: int | None = None,
                 clock_days: int = 0, multiplayer: bool | None = None, aot: bool = True) -> dict[str, Any]:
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
                return orchestrator.run_sandbox(jar_path, runtime=self.runtime, seconds=seconds or info["seconds"],
                                                name=display, run_id=rid, on_progress=progress, clock_days=clock_days,
                                                multiplayer=multiplayer, aot=aot)
        except Exception as ex:
            log.exception("run %s failed", rid)
            return {"file": display, "modName": display, "verdict": "failed", "seconds": int(time.time() - started),
                    "summary": f"The sandbox itself failed: {str(ex)[:300]}", "token": {"read": False, "readBy": [], "sent": []},
                    "game": {"started": False}, "error": str(ex)[:500]}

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

    def screen(self, run_id: str) -> bytes | None:
        """Latest picture of a running game's screen (written by the runner every 5 s)."""
        with self.lock:
            info = self.live_runs.get(run_id)
            work = info.get("work") if info else None
        if not work:
            return None
        path = Path(work) / "out" / "screen.png"
        try:
            if path.stat().st_size > 4 * 1024 * 1024:
                return None
            data = path.read_bytes()
            return data if data.startswith(b"\x89PNG") else None
        except OSError:
            return None

    def dashboard(self, days: int = 30) -> dict[str, Any]:
        """Trends, top lists, the last test-suite run and host health for the dashboard overview."""
        return dashboard_stats(self, days)


RANK = {"malicious": 3, "suspicious": 2, "nothing": 1, "failed": 0}
FAMILY_MIN = 0.5      # shown as a note
FAMILY_STRONG = 0.8   # with a malicious run: suspicious


def boot_failure(report: dict[str, Any]) -> bool:
    """Failed for a reason that is not the mod: Docker trouble, boot timeout - worth a second attempt."""
    if report.get("verdict") != "failed":
        return False
    text = report.get("summary", "")
    game = report.get("game") or {}
    return not (game.get("unsupportedVersion") or game.get("unsupportedLoader") or "Fabric could not load" in text or "Built for Minecraft" in text
                or game.get("crash"))


def needs_second_run(report: dict[str, Any]) -> bool:
    """Nothing conclusive, but signs that the mod waits or hides."""
    if report.get("verdict") not in ("nothing", "suspicious"):
        return False
    token = report.get("token") or {}
    return bool((report.get("antiAnalysis") or {}).get("evasive")
                or any(d.get("hidden") and d.get("webhook") for d in report.get("decoded") or [])
                or (token.get("read") and not token.get("sent"))
                or (report.get("family") or {}).get("similarity", 0) >= FAMILY_MIN)


def merge_runs(first: dict[str, Any], second: dict[str, Any], variant: dict[str, Any]) -> dict[str, Any]:
    """The more conclusive run becomes the report; the other one is summarised in it."""
    how = "clock +" + str(variant.get("clock_days", 0)) + " days" + (", server join" if variant.get("multiplayer") else "")
    if RANK.get(second.get("verdict"), 0) > RANK.get(first.get("verdict"), 0):
        main, other, label = second, first, "firstRun"
        note = f"a second run ({how}) found more than the first one"
    else:
        main, other, label = first, second, "secondRun"
        note = f"a second run ({how}) found nothing more"
    main[label] = {"verdict": other.get("verdict"), "summary": other.get("summary", "")[:400], "variant": how}
    for key in ("family", "official"):
        if key in other and key not in main:
            main[key] = other[key]
    orchestrator.add_findings(main, notes=[note])
    return main


def match_family(svc: "SandboxService", report: dict[str, Any], sha: str, fingerprint: list[str]) -> None:
    """Compares the jar's code fingerprint with earlier malicious/suspicious runs (renamed/repacked rats)."""
    if len(fingerprint) < 30:
        return
    best, best_sim = None, 0.0
    for row, feats in svc.history.families():
        if row["sha256"] == sha:
            continue
        sim = staticscan.similarity(fingerprint, feats)
        if sim > best_sim:
            best, best_sim = row, sim
    if best is None or best_sim < FAMILY_MIN:
        return
    report["family"] = {"runId": best["run_id"], "file": best["file"], "verdict": best["verdict"],
                        "similarity": round(best_sim, 2), "sha256": best["sha256"]}
    text = f"shares {int(best_sim * 100)}% of its code with {best['file']} ({best['verdict']}, run {best['run_id']})"
    if best["verdict"] == "malicious" and best_sim >= FAMILY_STRONG:
        orchestrator.add_findings(report, sus=[text])
    else:
        orchestrator.add_findings(report, notes=[text])


TECHNIQUES = [("session token theft", r"decoy session token"), ("Discord token theft", r"fake Discord token"),
              ("browser data theft", r"sent the fake (browser|credit card)"),
              ("wallet theft", r"sent the fake (wallet|seed)"), ("searching for secrets", r"looked for|read "),
              ("clipper", r"clipper"), ("DPAPI decryption", r"DPAPI"), ("time bomb", r"time bomb"),
              ("VM/sandbox checks", r"VM/sandbox"), ("spreading", r"spreads|mods folders"), ("autostart", r"autostart"),
              ("crypto miner", r"mining|miner"), ("hidden reflection", r"reflection"), ("downloaded code", r"downloaded"),
              ("webhook/paste upload", r"uploaded data|webhook|paste"), ("camouflage", r"imitate|framework"),
              ("hidden program", r"hidden program|dropped a program"), ("raw connections", r"raw connections"),
              ("remote control", r"WebSocket|remote config")]
_IMAGES_CACHE: dict[str, Any] = {"t": 0.0, "v": []}


def _meminfo() -> dict[str, int]:
    out = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                out[k] = int(v.split()[0]) * 1024
    except (OSError, ValueError):
        pass
    return out


def _docker_images() -> list[dict[str, str]]:
    if time.time() - _IMAGES_CACHE["t"] < 60:
        return _IMAGES_CACHE["v"]
    try:
        r = orchestrator._docker("images", "--format", "{{.Repository}}:{{.Tag}}|{{.Size}}|{{.CreatedSince}}",
                                 timeout=15, check=False)
        imgs = [dict(zip(("image", "size", "created"), line.split("|"))) for line in r.stdout.splitlines()
                if line.startswith("antirat-sandbox")]
    except Exception:
        imgs = []
    _IMAGES_CACHE.update(t=time.time(), v=imgs)
    return imgs


def dashboard_stats(svc: "SandboxService", days: int = 30) -> dict[str, Any]:
    import collections
    import datetime as dt
    rows = svc.history.recent(days)
    per_day: dict[str, dict[str, Any]] = {}
    hosts, hooks, techs, files = collections.Counter(), collections.Counter(), collections.Counter(), {}
    phase_sum: dict[str, list[float]] = collections.defaultdict(list)
    flags = collections.Counter()
    same_code = 0
    for r in rows:
        day = dt.datetime.fromtimestamp(r["started"] or 0).strftime("%Y-%m-%d")
        d = per_day.setdefault(day, {"day": day, "malicious": 0, "suspicious": 0, "nothing": 0, "failed": 0,
                                     "cached": 0, "boot": [], "seconds": []})
        f = files.setdefault(r["sha256"], {"sha256": r["sha256"], "file": r["file"], "count": 0, "verdict": r["verdict"],
                                           "last": r["started"], "id": r["id"]})
        f["count"] += 1
        if r["cached_from"]:
            d["cached"] += 1
            if r["code_hash"] and '"sameCode"' in (r["report"] or ""):
                same_code += 1
            continue
        d[r["verdict"] if r["verdict"] in d else "failed"] += 1
        try:
            rep = json.loads(r["report"] or "{}")
        except ValueError:
            rep = {}
        game = rep.get("game") or {}
        tm = rep.get("timings") or {}
        for k in ("dependencies", "prepare", "boot", "run", "analyse", "total"):
            if isinstance(tm.get(k), (int, float)):
                phase_sum[k].append(float(tm[k]))
        if tm:
            flags["timed"] += 1
            flags["aot"] += bool(tm.get("aotCache"))
            flags["quiet"] += bool(tm.get("quietStop"))
        boot = game.get("titleAt") or game.get("bootSeconds")
        if isinstance(boot, (int, float)) and boot > 0:
            d["boot"].append(boot)
        if r["seconds"]:
            d["seconds"].append(r["seconds"])
        if r["verdict"] in ("malicious", "suspicious"):
            seen = set()
            for h in rep.get("http") or []:
                host = str(h.get("host", ""))
                if host and not orchestrator.GAME_HOSTS.search(host):
                    seen.add(host)
                    m = re.search(r"/api/webhooks/(\d+)", str(h.get("path", "")))
                    if m:
                        hooks[f"{host}/api/webhooks/{m.group(1)}"] += 1
            for c in rep.get("canariesSent") or []:
                seen.add(str(c.get("host", "")))
            hosts.update(h for h in seen if h)
            text = " ".join(x.get("text", "") for x in rep.get("reasons") or []) or (r["summary"] or "")
            techs.update(name for name, rx in TECHNIQUES if re.search(rx, text, re.I))
    today = dt.date.today()
    series = []
    for i in range(days - 1, -1, -1):
        day = (today - dt.timedelta(days=i)).strftime("%Y-%m-%d")
        d = per_day.get(day) or {"day": day, "malicious": 0, "suspicious": 0, "nothing": 0, "failed": 0, "cached": 0,
                                 "boot": [], "seconds": []}
        runs = d["malicious"] + d["suspicious"] + d["nothing"] + d["failed"]
        series.append({"day": day, "malicious": d["malicious"], "suspicious": d["suspicious"], "nothing": d["nothing"],
                       "failed": d["failed"], "cached": d["cached"], "runs": runs,
                       "failedRate": round(d["failed"] / runs, 3) if runs else None,
                       "boot": round(sum(d["boot"]) / len(d["boot"]), 1) if d["boot"] else None,
                       "seconds": round(sum(d["seconds"]) / len(d["seconds"]), 1) if d["seconds"] else None})
    phases = {k: round(sum(v) / len(v), 1) for k, v in phase_sum.items() if v}
    phases.update({"runs": flags["timed"], "aotRuns": flags["aot"], "quietRuns": flags["quiet"], "sameCode": same_code})
    suite = None
    try:
        suite = json.loads((svc.state / "testsuite.json").read_text())
    except (OSError, ValueError):
        pass
    ops = None
    try:
        ops = json.loads((svc.state / "maintenance.json").read_text())
    except (OSError, ValueError):
        pass
    try:
        load = os.getloadavg()
    except OSError:
        load = (0.0, 0.0, 0.0)
    try:
        disk = shutil.disk_usage(svc.state)
        disk_d = {"total": disk.total, "used": disk.used, "free": disk.free}
    except OSError:
        disk_d = {}
    with svc.lock:
        running = sum(1 for r in svc.live_runs.values() if r["phase"] != "queued")
    return {"days": series,
            "top": {"hosts": hosts.most_common(10), "webhooks": hooks.most_common(10), "techniques": techs.most_common(12),
                    "files": sorted(files.values(), key=lambda f: (-f["count"], -(f["last"] or 0)))[:10]},
            "testsuite": suite, "ops": ops, "phases": phases,
            "health": {"load": [round(x, 2) for x in load], "cpus": os.cpu_count(), "memory": _meminfo(), "disk": disk_d,
                       "images": _docker_images(), "running": running, "waiting": svc.waiting(), "parallel": svc.parallel,
                       "queueLimit": svc.queue_limit, "storedJars": len(list(svc.jars.glob("*.jar")))},
            "engine": orchestrator.ENGINE, "time": time.time()}
