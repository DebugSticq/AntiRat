"""Is this the official file of a known mod - or a modified copy of one?

1. Exact match: the jar's SHA-1 on Modrinth (and, with CURSEFORGE_API_KEY, its fingerprint on CurseForge).
2. No exact match but fabric.mod.json names a mod and version that exist on Modrinth: download that official file
   (SHA-512 verified) and compare class by class. Classes the official file does not have, or that differ, are what
   an infected copy adds ("3 classes injected").

Runs on the sandbox host (it has internet, the sandbox does not). Network errors simply mean "unknown".
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

UA = {"User-Agent": "antirat-sandbox (github.com/DebugSticq/AntiRat)"}
MODRINTH = "https://api.modrinth.com/v2"
MAX_BYTES = 110 * 1024 * 1024
_CACHE: dict[str, tuple[float, Any]] = {}


def _get(url: str, headers: dict[str, str] | None = None, data: bytes | None = None, timeout: float = 12) -> Any:
    hit = _CACHE.get(url) if data is None else None
    if hit and time.time() - hit[0] < 6 * 3600:
        return hit[1]
    req = urllib.request.Request(url, data=data, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        value = json.loads(r.read(4 * 1024 * 1024))
    if data is None:
        if len(_CACHE) > 500:
            _CACHE.clear()
        _CACHE[url] = (time.time(), value)
    return value


def murmur2_curseforge(data: bytes) -> int:
    """CurseForge's file fingerprint: MurmurHash2 (seed 1) over the bytes without whitespace (9, 10, 13, 32)."""
    b = bytes(x for x in data if x not in (9, 10, 13, 32))
    m, r, length = 0x5BD1E995, 24, len(b)
    h = (1 ^ length) & 0xFFFFFFFF
    i = 0
    while length - i >= 4:
        k = int.from_bytes(b[i:i + 4], "little")
        k = (k * m) & 0xFFFFFFFF
        k ^= k >> r
        k = (k * m) & 0xFFFFFFFF
        h = (h * m) & 0xFFFFFFFF
        h ^= k
        i += 4
    rest = length - i
    if rest == 3:
        h ^= b[i + 2] << 16
    if rest >= 2:
        h ^= b[i + 1] << 8
    if rest >= 1:
        h ^= b[i]
        h = (h * m) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * m) & 0xFFFFFFFF
    h ^= h >> 15
    return h


def _project(pid: str) -> dict[str, Any]:
    try:
        p = _get(f"{MODRINTH}/project/{urllib.parse.quote(pid)}")
        return {"title": p.get("title") or pid, "slug": p.get("slug") or pid, "downloads": p.get("downloads", 0)}
    except Exception:
        return {"title": pid, "slug": pid, "downloads": 0}


def modrinth_exact(data: bytes) -> dict[str, Any] | None:
    try:
        v = _get(f"{MODRINTH}/version_file/{hashlib.sha1(data).hexdigest()}?algorithm=sha1")
    except Exception:
        return None
    p = _project(v.get("project_id", ""))
    return {"source": "Modrinth", "exact": True, "project": p["title"], "slug": p["slug"], "downloads": p["downloads"],
            "version": v.get("version_number", ""), "url": f"https://modrinth.com/mod/{p['slug']}/version/{v.get('id', '')}"}


def curseforge_exact(data: bytes) -> dict[str, Any] | None:
    key = os.environ.get("CURSEFORGE_API_KEY", "").strip()
    if not key:
        return None
    try:
        fp = murmur2_curseforge(data)
        res = _get("https://api.curseforge.com/v1/fingerprints/432", {"x-api-key": key, "Content-Type": "application/json"},
                   json.dumps({"fingerprints": [fp]}).encode())
        matches = (res.get("data") or {}).get("exactMatches") or []
        if not matches:
            return None
        f = matches[0].get("file") or {}
        mod = _get(f"https://api.curseforge.com/v1/mods/{f.get('modId')}", {"x-api-key": key}).get("data") or {}
        return {"source": "CurseForge", "exact": True, "project": mod.get("name") or f.get("displayName", ""),
                "slug": mod.get("slug", ""), "downloads": mod.get("downloadCount", 0), "version": f.get("displayName", ""),
                "url": ((mod.get("links") or {}).get("websiteUrl") or "") + (f"/files/{f.get('id')}" if f.get("id") else "")}
    except Exception:
        return None


def _meta(jar: Path) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(jar) as z:
            return json.loads(z.read("fabric.mod.json")[:256 * 1024].decode("utf-8", "replace"))
    except Exception:
        return {}


def _classes(data: bytes) -> dict[str, str]:
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        total = 0
        for info in z.infolist():
            if not info.filename.endswith(".class") or info.file_size > 4 * 1024 * 1024:
                continue
            total += info.file_size
            if total > 200 * 1024 * 1024:
                break
            out[info.filename] = hashlib.sha256(z.read(info)).hexdigest()
    return out


def diff_jars(ours: bytes, official: bytes) -> dict[str, Any]:
    a, b = _classes(ours), _classes(official)
    added = sorted(n for n in a if n not in b)
    changed = sorted(n for n in a if n in b and a[n] != b[n])
    removed = sorted(n for n in b if n not in a)
    name = lambda n: n[:-6].replace("/", ".")
    return {"added": [name(n) for n in added[:60]], "changed": [name(n) for n in changed[:60]],
            "removed": [name(n) for n in removed[:30]], "same": sum(1 for n in a if b.get(n) == a[n]),
            "counts": {"added": len(added), "changed": len(changed), "removed": len(removed)}}


def modrinth_by_meta(jar: Path, data: bytes, aliases: dict[str, str] | None = None) -> dict[str, Any] | None:
    meta = _meta(jar)
    mod_id, version = str(meta.get("id") or ""), str(meta.get("version") or "")
    if not mod_id or not version or "${" in version:
        return None
    for slug in dict.fromkeys([(aliases or {}).get(mod_id, mod_id), mod_id, mod_id.replace("_", "-")]):
        try:
            versions = _get(f"{MODRINTH}/project/{urllib.parse.quote(slug)}/version")
        except Exception:
            continue
        norm = lambda s: re.sub(r"[^0-9a-z.]+", "", s.lower())
        want = norm(version)
        v = next((x for x in versions if norm(x.get("version_number", "")) == want), None) or \
            next((x for x in versions if want and want in norm(x.get("version_number", ""))), None)
        if not v:
            continue
        f = next((x for x in v.get("files", []) if x.get("primary")), (v.get("files") or [None])[0])
        if not f or f.get("size", 0) > MAX_BYTES:
            return None
        try:
            with urllib.request.urlopen(urllib.request.Request(f["url"], headers=UA), timeout=60) as r:
                off = r.read(MAX_BYTES + 1)
        except Exception:
            return None
        if hashlib.sha512(off).hexdigest() != f.get("hashes", {}).get("sha512"):
            return None
        p = _project(v.get("project_id", slug))
        return {"source": "Modrinth", "exact": False, "project": p["title"], "slug": p["slug"], "downloads": p["downloads"],
                "version": v.get("version_number", ""), "url": f"https://modrinth.com/mod/{p['slug']}/version/{v.get('id', '')}",
                "diff": diff_jars(data, off)}
    return None


def check(jar: Path, aliases: dict[str, str] | None = None) -> dict[str, Any] | None:
    """Official-file information for a jar, or None when it is not a known mod (or the lookup failed)."""
    if os.environ.get("SANDBOX_OFFICIAL_CHECK", "1") != "1":
        return None
    try:
        data = jar.read_bytes()
    except OSError:
        return None
    return modrinth_exact(data) or curseforge_exact(data) or modrinth_by_meta(jar, data, aliases)


def findings(off: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    """(suspicious reasons, notes)."""
    if not off:
        return [], []
    name = f"{off['project']} {off['version']}".strip()
    if off.get("exact"):
        return [], [f"identical to the official file of {name} on {off['source']}"]
    d = off.get("diff") or {}
    c = d.get("counts") or {}
    sus = []
    if c.get("added"):
        sus.append(f"contains {c['added']} class(es) that the official {name} does not have - possibly injected "
                   f"({', '.join(d['added'][:3])})")
    if c.get("changed"):
        sus.append(f"differs from the official {name} in {c['changed']} class(es) ({', '.join(d['changed'][:3])})")
    notes = [] if sus else [f"same classes as the official {name} on {off['source']} (only the jar differs)"]
    return sus, notes
