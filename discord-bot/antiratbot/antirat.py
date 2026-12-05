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


class AntiRatScanner:
    def __init__(self, data_dir: Path, repo: str):
        self.dir = data_dir
        self.repo = repo
        self.jar = data_dir / "antirat.jar"
        self.version_file = data_dir / "antirat.version"
        self.rules_cache = data_dir / "rules-cache"
        self.rules_cache.mkdir(parents=True, exist_ok=True)
        self._sem = asyncio.Semaphore(2)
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
        heap = int(os.environ.get("SCANNER_HEAP_MB", "0") or 0) or min(3072, max(768, int(768 + mb * 16)))
        data = await self._run(*args, timeout=int(180 + mb * 3), heap_mb=heap)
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
