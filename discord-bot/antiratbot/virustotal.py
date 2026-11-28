"""VirusTotal hash lookup (API v3). Only the SHA-256 is sent - files are never uploaded."""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

import aiohttp

log = logging.getLogger("antirat.virustotal")


@dataclass
class VtResult:
    known: bool
    malicious: int = 0
    suspicious: int = 0
    total: int = 0
    names: tuple[str, ...] = ()


class VirusTotal:
    API = "https://www.virustotal.com/api/v3/files/{}"

    def __init__(self, key: str):
        self.key = key
        self.cache: dict[str, tuple[float, VtResult]] = {}
        self.lock = asyncio.Lock()
        self.last = 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.key)

    async def lookup(self, session: aiohttp.ClientSession, sha256: str) -> VtResult | None:
        if not self.key or not sha256:
            return None
        hit = self.cache.get(sha256)
        if hit and time.monotonic() - hit[0] < 3600:
            return hit[1]
        async with self.lock:  # free API: 4 requests per minute
            wait = 15.5 - (time.monotonic() - self.last)
            if wait > 0:
                await asyncio.sleep(min(wait, 16))
            self.last = time.monotonic()
            try:
                async with session.get(self.API.format(sha256), headers={"x-apikey": self.key},
                                       timeout=aiohttp.ClientTimeout(total=15)) as r:
                    if r.status == 404:
                        res = VtResult(known=False)
                    elif r.status == 200:
                        attrs = (await r.json()).get("data", {}).get("attributes", {})
                        stats = attrs.get("last_analysis_stats", {})
                        names = []
                        for engine in (attrs.get("last_analysis_results") or {}).values():
                            if engine.get("category") == "malicious" and engine.get("result"):
                                names.append(engine["result"])
                        res = VtResult(known=True, malicious=int(stats.get("malicious", 0)),
                                       suspicious=int(stats.get("suspicious", 0)),
                                       total=sum(int(v) for v in stats.values() if isinstance(v, int)),
                                       names=tuple(dict.fromkeys(names))[:3])
                    else:
                        log.warning("VirusTotal answered HTTP %s", r.status)
                        return None
            except Exception as ex:
                log.warning("VirusTotal lookup failed: %s", ex)
                return None
        self.cache[sha256] = (time.monotonic(), res)
        return res
