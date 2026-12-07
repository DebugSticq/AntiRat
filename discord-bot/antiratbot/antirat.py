"""Runs the official AntiRat scanner jar (static analysis: reads bytecode, never executes the mod)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import platform
import shutil
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp

log = logging.getLogger("antirat.scanner")

GITHUB_API = "https://api.github.com/repos/{repo}"
RAW = "https://raw.githubusercontent.com/{repo}/main/rules/{name}"


@dataclass
class Finding:
    text: str
    weight: int

    @property
    def location(self) -> str:
        m = re.search(r", in ([^)]+)\)", self.text)
        return m.group(1) if m else ""

    @property
    def message(self) -> str:
        t = re.sub(r"\s*\([+-]\d+(, in [^)]+)?\)", "", self.text)
        t = re.sub(r"^\[(external|nested [^\]]+)\]\s*", "", t)
        return t.strip()

    @property
    def nested(self) -> str:
        m = re.match(r"\[nested ([^\]]+)\]", self.text)
        return m.group(1) if m else ""

    @property
    def kind(self) -> str:
        """Emoji key for this finding."""
        t = self.text.lower()
        if "known rat" in t or "blocklist" in t:
            return "rat"
        if "webhook" in t or "telegram" in t:
            return "webhook"
        if "token" in t or "session" in t or "accesstoken" in t:
            return "token"
        if "obfusc" in t or "decrypt" in t or "confusable" in t or "malformed" in t:
            return "lock"
        if "autostart" in t or "persist" in t or "startup" in t or "registry" in t:
            return "lock"
        if "shell" in t or "process" in t or "powershell" in t or "command" in t or "executable" in t:
            return "process"
        if "browser" in t or "file" in t or "discord" in t or "leveldb" in t or "password" in t:
            return "file"
        if "network" in t or "http" in t or "url" in t or "paste" in t or "upload" in t:
            return "network"
        if "reviewed by antirat" in t:
            return "reviewed"
        if "modrinth" in t:
            return "verified"
        return "warn"


@dataclass
class ScanResult:
    file: str
    mod_id: str
    name: str
    version: str
    loader: str
    minecraft: str
    depends: list[str]
    score: int
    suspicious: bool
    blocklisted: bool
    sha1: str
    sha256: str
    modrinth: str
    modrinth_version: str
    error: str
    webhooks: list[str]
    findings: list[Finding]
    antirat_version: str = ""
    rules: int = 0
    threshold: int = 10
    blocklist_note: str = ""
    reviewed: bool = False
    reviewed_as: str = ""
    review_note: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        if self.blocklisted:
            return "rat"
        if self.reviewed:
            return "reviewed"
        if self.score >= self.threshold:
            return "suspicious"
        if self.score > 0:
            return "low"
        return "clean"


DAEMON_MAX_MB = 40          # bigger jars get a one-shot JVM with more memory
DAEMON_MAX_REQUESTS = 400   # fresh JVM now and then (memory hygiene)
DAEMON_IDLE = 15 * 60       # idle daemons are stopped to free RAM
DAEMON_HEAP_MB = 1024


class _Daemon:
    """One long-running scanner JVM (java -jar antirat.jar --serve). Requests are answered one at a time."""

    def __init__(self, scanner: "AntiRatScanner"):
        self.scanner = scanner
        self.proc: asyncio.subprocess.Process | None = None
        self.lock = asyncio.Lock()
        self.served = 0
        self.last = time.monotonic()
        self.key: tuple = ()
        self.ids = 0

    def alive(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    async def stop(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.stdin.write(b"quit\t0\n")  # type: ignore[union-attr]
            await asyncio.wait_for(proc.wait(), 3)
        except Exception:
            try:
                proc.kill()
            except ProcessLookupError:
                pass

    async def start(self) -> None:
        sc = self.scanner
        heap = int(os.environ.get("SCANNER_HEAP_MB", "0") or 0) or DAEMON_HEAP_MB
        self.proc = await asyncio.create_subprocess_exec(
            sc.java, f"-Xmx{heap}m", "-XX:+UseSerialGC", "-Djava.awt.headless=true", "-jar", str(sc.jar),
            "--rules-cache", str(sc.rules_cache), "--serve",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            env={"PATH": os.environ.get("PATH", ""), "HOME": str(sc.dir), "LANG": "C.UTF-8"}, limit=64 * 1024 * 1024)
        try:
            first = await asyncio.wait_for(self.proc.stdout.readline(), 45)  # type: ignore[union-attr]
        except asyncio.TimeoutError:
            first = b""
        if not first.startswith(b"ready\t"):
            await self.stop()
            raise RuntimeError("scanner jar has no --serve mode")
        self.key, self.served, self.last = sc.daemon_key(), 0, time.monotonic()

    async def request(self, cmd: str, *fields: str, timeout: float) -> dict[str, Any]:
        async with self.lock:
            if self.alive() and (self.key != self.scanner.daemon_key() or self.served >= DAEMON_MAX_REQUESTS):
                await self.stop()  # new jar or new rules: start fresh
            if not self.alive():
                await self.start()
            self.ids += 1
            rid = str(self.ids)
            line = "\t".join([cmd, rid, *fields]) + "\n"
            if any("\t" in f or "\n" in f for f in fields):
                raise RuntimeError("bad request")
            assert self.proc and self.proc.stdin and self.proc.stdout
            try:
                self.proc.stdin.write(line.encode("utf-8"))
                await self.proc.stdin.drain()
                while True:
                    raw = await asyncio.wait_for(self.proc.stdout.readline(), timeout)
                    if not raw:
                        raise RuntimeError("scanner stopped")
                    got, _, payload = raw.decode("utf-8", "replace").rstrip("\n").partition("\t")
                    if got == rid:
                        break
            except (asyncio.TimeoutError, RuntimeError, ConnectionError, OSError):
                await self.stop()
                raise
            self.served += 1
            self.last = time.monotonic()
        if cmd == "ping":
            return {"pong": payload == "pong"}
        data = json.loads(payload)
        if isinstance(data, dict) and "error" in data and "results" not in data and "entries" not in data:
            raise RuntimeError("scanner: " + str(data["error"])[:300])
        return data


class AntiRatScanner:
    def __init__(self, data_dir: Path, repo: str):
        self.dir = data_dir
        self.repo = repo
        self.jar = data_dir / "antirat.jar"
        self.version_file = data_dir / "antirat.version"
        self.rules_cache = data_dir / "rules-cache"
        self.rules_cache.mkdir(parents=True, exist_ok=True)
        cpus = os.cpu_count() or 2
        self.workers = max(1, min(8, int(os.environ.get("SCANNER_WORKERS", "0") or 0) or min(4, cpus)))
        self._sem = asyncio.Semaphore(self.workers)
        self._daemons = [_Daemon(self) for _ in range(self.workers)]
        self._serve_ok: bool | None = None   # None = not tried with this jar yet
        self._serve_jar = ""
        self.stats = {"daemon": 0, "oneshot": 0, "ms": 0.0}
        self._blocklist: dict[str, str] = {}
        self._trusted: dict[str, dict[str, str]] = {}
        self._blocklist_time = 0.0
        self._blocklist_rules = 0
        self.java = shutil.which("java") or ""
        self.jre_dir = data_dir / "jre"

    # ---------------------------------------------------------------- updates
    @property
    def installed_version(self) -> str:
        try:
            return self.version_file.read_text().strip()
        except OSError:
            return ""

    async def update(self, session: aiohttp.ClientSession) -> str | None:
        """Downloads the latest official release jar if it is newer; verifies its SHA-256. Returns the new version."""
        async with session.get(GITHUB_API.format(repo=self.repo) + "/releases/latest",
                               headers={"Accept": "application/vnd.github+json"}) as r:
            if r.status != 200:
                raise RuntimeError(f"GitHub releases: HTTP {r.status}")
            rel = await r.json()
        tag = str(rel.get("tag_name", "")).lstrip("v")
        if not tag or (tag == self.installed_version and self.jar.is_file()):
            return None
        assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
        jar_name = f"antirat-{tag}.jar"
        if jar_name not in assets or jar_name + ".sha256" not in assets:
            raise RuntimeError(f"release {tag} has no {jar_name} + .sha256")
        async with session.get(assets[jar_name + ".sha256"]) as r:
            expected = (await r.text()).split()[0].lower()
        tmp = self.dir / (jar_name + ".part")
        h = hashlib.sha256()
        async with session.get(assets[jar_name]) as r:
            if r.status != 200:
                raise RuntimeError(f"download {jar_name}: HTTP {r.status}")
            with tmp.open("wb") as f:
                async for chunk in r.content.iter_chunked(65536):
                    h.update(chunk)
                    f.write(chunk)
        if h.hexdigest() != expected:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"{jar_name}: SHA-256 mismatch - not installed")
        os.replace(tmp, self.jar)
        self.version_file.write_text(tag)
        self._blocklist_time = 0
        log.info("AntiRat scanner %s installed (sha256 %s)", tag, expected)
        return tag

    async def refresh_rules(self, session: aiohttp.ClientSession) -> bool:
        """Downloads the signed online rules (the jar verifies the signature before using them)."""
        files = {}
        for name in ("rules.bin", "rules.bin.sig"):
            async with session.get(RAW.format(repo=self.repo, name=name)) as r:
                if r.status == 404:
                    return False
                if r.status != 200:
                    raise RuntimeError(f"{name}: HTTP {r.status}")
                files[name] = await r.read()
        changed = False
        for name, data in files.items():
            p = self.rules_cache / name
            if not p.is_file() or p.read_bytes() != data:
                p.write_bytes(data)
                changed = True
        if changed:
            self._blocklist_time = 0
        return changed

    # ---------------------------------------------------------------- java
    async def ensure_java(self, session: aiohttp.ClientSession) -> str:
        """Uses the system Java (21+) or downloads a portable Temurin JRE 21 into data/jre (Pelican images have no
        Java). The download is verified against the SHA-256 published by Adoptium."""
        for candidate in [self.java] + sorted(str(p) for p in self.jre_dir.glob("*/bin/java")):
            if candidate and await self._java_ok(candidate):
                self.java = candidate
                return candidate
        arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(platform.machine().lower())
        if not arch:
            raise RuntimeError(f"no portable Java for {platform.machine()} - install Java 21+")
        api = (f"https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture={arch}"
               f"&image_type=jre&os=linux&vendor=eclipse")
        async with session.get(api) as r:
            if r.status != 200:
                raise RuntimeError(f"Adoptium API: HTTP {r.status}")
            pkg = (await r.json())[0]["binary"]["package"]
        tmp = self.dir / "jre.tar.gz.part"
        h = hashlib.sha256()
        log.info("Downloading Java runtime %s …", pkg["name"])
        async with session.get(pkg["link"], timeout=aiohttp.ClientTimeout(total=600)) as r:
            with tmp.open("wb") as f:
                async for chunk in r.content.iter_chunked(1 << 16):
                    h.update(chunk)
                    f.write(chunk)
        if h.hexdigest() != pkg["checksum"].lower():
            tmp.unlink(missing_ok=True)
            raise RuntimeError("Java download: checksum mismatch")
        shutil.rmtree(self.jre_dir, ignore_errors=True)
        self.jre_dir.mkdir(parents=True)
        await asyncio.to_thread(self._extract, tmp, self.jre_dir)
        tmp.unlink(missing_ok=True)
        found = sorted(self.jre_dir.glob("*/bin/java"))
        if not found:
            raise RuntimeError("Java download: no java binary in the archive")
        self.java = str(found[0])
        log.info("Java runtime ready: %s", self.java)
        return self.java

    @staticmethod
    def _extract(archive: Path, dest: Path) -> None:
        with tarfile.open(archive, "r:gz") as tar:
            try:
                tar.extractall(dest, filter="tar")  # keeps the executable bits, rejects absolute/.. paths
            except TypeError:  # Python without extraction filters
                root = dest.resolve()
                for m in tar.getmembers():
                    target = (dest / m.name).resolve()
                    if not str(target).startswith(str(root)) or m.issym() and os.path.isabs(m.linkname):
                        raise RuntimeError("unsafe path in Java archive")
                tar.extractall(dest)

    @staticmethod
    async def _java_ok(java: str) -> bool:
        try:
            proc = await asyncio.create_subprocess_exec(java, "-version", stdout=asyncio.subprocess.PIPE,
                                                        stderr=asyncio.subprocess.PIPE)
            _, err = await asyncio.wait_for(proc.communicate(), 30)
            m = re.search(r'version "(\d+)', err.decode("utf-8", "replace"))
            return proc.returncode == 0 and bool(m) and int(m.group(1)) >= 21
        except Exception:
            return False

    # ---------------------------------------------------------------- running
    def available(self) -> bool:
        return self.jar.is_file() and bool(self.java)

    def daemon_key(self) -> tuple:
        """Changes when the jar or the downloaded rules change - daemons then restart with the new ones."""
        def mt(p: Path) -> float:
            try:
                return p.stat().st_mtime
            except OSError:
                return 0.0
        return (self.java, mt(self.jar), mt(self.rules_cache / "rules.bin"), mt(self.rules_cache / "rules.bin.sig"))

    async def _via_daemon(self, cmd: str, *fields: str, timeout: float) -> dict[str, Any] | None:
        """Answer from a running scanner JVM, or None (then the caller starts a one-shot JVM)."""
        jar_id = f"{self.jar}:{self.daemon_key()[1]}"
        if self._serve_jar != jar_id:
            self._serve_jar, self._serve_ok = jar_id, None
        if self._serve_ok is False or os.environ.get("SCANNER_DAEMON", "1") == "0":
            return None
        idle = [d for d in self._daemons if not d.lock.locked()]
        free = next((d for d in idle if d.alive()), idle[0] if idle else self._daemons[0])  # warm JVMs first
        try:
            data = await free.request(cmd, *fields, timeout=timeout)
            self._serve_ok = True
            return data
        except RuntimeError as ex:
            if "no --serve mode" in str(ex):
                self._serve_ok = False
                log.info("scanner %s has no --serve mode - one JVM per scan", self.installed_version or "?")
            else:
                log.warning("scanner daemon: %s - falling back to a one-shot JVM", ex)
            return None
        except (asyncio.TimeoutError, OSError, ValueError) as ex:
            log.warning("scanner daemon: %s - falling back to a one-shot JVM", type(ex).__name__)
            return None

    async def warm(self) -> None:
        """Starts one scanner JVM in advance, so the first scan after a restart is fast too."""
        if self.available():
            async with self._sem:
                try:
                    await self._daemons[0].request("ping", timeout=60)
                    self._serve_ok = True
                except Exception as ex:
                    log.debug("scanner warm-up: %s", ex)

    async def stop_idle(self) -> None:
        for d in self._daemons:
            if d.alive() and not d.lock.locked() and time.monotonic() - d.last > DAEMON_IDLE:
                await d.stop()

    async def close(self) -> None:
        for d in self._daemons:
            await d.stop()

    async def _run(self, *args: str, timeout: int = 180, heap_mb: int = 768) -> dict[str, Any]:
        if not self.available():
            raise RuntimeError("scanner not ready (Java missing or AntiRat jar not downloaded yet)")
        cmd = [self.java, f"-Xmx{heap_mb}m", "-Djava.awt.headless=true", "-jar", str(self.jar),
               "--rules-cache", str(self.rules_cache), *args]
        async with self._sem:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env={"PATH": os.environ.get("PATH", ""), "HOME": str(self.dir), "LANG": "C.UTF-8"})
            try:
                out, err = await asyncio.wait_for(proc.communicate(), timeout)
            except asyncio.TimeoutError:
                proc.kill()
                raise RuntimeError("scanner timed out")
        text = out.decode("utf-8", "replace").strip()
        start = text.find("{")
        if proc.returncode != 0 or start < 0:
            raise RuntimeError("scanner failed: " + err.decode("utf-8", "replace")[-300:])
        return json.loads(text[start:])

    async def scan(self, jar: Path, modrinth: bool = True) -> ScanResult:
        args = ["--json"] + ([] if modrinth else ["--no-modrinth"]) + [str(jar)]
        # big jars (modpacks with bundled libraries) need more time and memory
        mb = jar.stat().st_size / 1048576 if jar.exists() else 0
        t0 = time.monotonic()
        data = None
        if mb <= DAEMON_MAX_MB and self.available() and "\t" not in str(jar) and "\n" not in str(jar):
            async with self._sem:
                data = await self._via_daemon("scan", "1" if modrinth else "0", str(jar), timeout=int(120 + mb * 3))
            if data is not None:
                self.stats["daemon"] += 1
        if data is None:
            heap = int(os.environ.get("SCANNER_HEAP_MB", "0") or 0) or min(3072, max(768, int(768 + mb * 16)))
            data = await self._run(*args, timeout=int(180 + mb * 3), heap_mb=heap)
            self.stats["oneshot"] += 1
        self.stats["ms"] = round((time.monotonic() - t0) * 1000, 1)
        if not data.get("results"):
            raise RuntimeError("scanner returned no result")
        r = data["results"][0]
        res = ScanResult(
            file=r.get("file", jar.name), mod_id=r.get("modId", "?"), name=r.get("name", jar.name),
            version=r.get("version", ""), loader=r.get("loader", ""), minecraft=r.get("minecraft", ""),
            depends=list(r.get("depends", [])), score=int(r.get("score", 0)), suspicious=bool(r.get("suspicious")),
            blocklisted=bool(r.get("blocklisted")), sha1=r.get("sha1", ""), sha256=r.get("sha256", ""),
            modrinth=r.get("modrinth", "unknown"), modrinth_version=r.get("modrinthVersion", ""),
            error=r.get("error", ""), webhooks=list(r.get("webhooks", [])),
            findings=[Finding(f.get("text", ""), int(f.get("weight", 0))) for f in r.get("findings", [])],
            antirat_version=data.get("antirat", ""), rules=int(data.get("rules", 0)),
            threshold=int(data.get("threshold", 10)), reviewed=bool(r.get("reviewed")),
            reviewed_as=r.get("reviewedAs", ""), review_note=r.get("reviewNote", ""))
        if res.blocklisted:
            bl = await self.blocklist()
            res.blocklist_note = bl.get(res.sha256, "") or bl.get(res.sha1, "")
        return res

    async def blocklist(self) -> dict[str, str]:
        if time.monotonic() - self._blocklist_time > 600 or not self._blocklist:
            data = None
            if self.available():
                async with self._sem:
                    data = await self._via_daemon("blocklist", timeout=60)
            if data is None:
                data = await self._run("--json-blocklist", timeout=60)
            self._blocklist = {e["hash"]: e.get("note", "") for e in data.get("entries", [])}
            self._trusted = {t["hash"]: t for t in data.get("trusted", [])}  # older scanner jars have none
            self._blocklist_rules = int(data.get("rules", 0))
            self._blocklist_time = time.monotonic()
        return self._blocklist

    async def trusted(self) -> dict[str, dict[str, str]]:
        """SHA-256 -> {modId, version, note} of files reviewed by the AntiRat team."""
        await self.blocklist()
        return self._trusted

    @property
    def blocklist_rules(self) -> int:
        return self._blocklist_rules


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def mask_webhook(url: str) -> str:
    """https://discord.com/api/webhooks/123.../AbCd...  -> keeps the id, hides most of the secret."""
    m = re.match(r"(https?://[^/]+/api/webhooks/\d+/)(.+)", url)
    if not m:
        return url[:40] + "…" if len(url) > 40 else url
    secret = m.group(2)
    return m.group(1) + secret[:4] + "•" * 8
