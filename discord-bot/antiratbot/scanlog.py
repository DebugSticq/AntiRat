"""Scan history for the admin dashboard: one JSON line per static scan (uploads, /scan, links, reports, reviews).

Only metadata is stored (file name, hash, verdict, score, who and where) - never the file itself. The log is capped:
when it grows past MAX_BYTES the oldest entries are dropped.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

MAX_BYTES = 8 * 1024 * 1024
KEEP_LINES = 20000


class ScanLog:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self._cache: tuple[float, list[dict[str, Any]]] | None = None

    def record(self, result: Any, ctx: dict[str, Any] | None = None) -> None:
        ctx = ctx or {}
        entry = {
            "t": round(time.time(), 1), "sha256": getattr(result, "sha256", ""), "file": getattr(result, "file", ""),
            "name": getattr(result, "name", "") or "", "verdict": getattr(result, "verdict", ""),
            "score": getattr(result, "score", 0), "threshold": getattr(result, "threshold", 0),
            "loader": getattr(result, "loader", ""), "blocklisted": bool(getattr(result, "blocklisted", False)),
            "reviewed": bool(getattr(result, "reviewed", False)),
            "source": str(ctx.get("source", ""))[:30],
            "user": str(ctx.get("user", ""))[:80], "userId": str(ctx.get("user_id", ""))[:24],
            "guild": str(ctx.get("guild", ""))[:100], "guildId": str(ctx.get("guild_id", ""))[:24],
            "channel": str(ctx.get("channel", ""))[:100],
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self.lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
            try:
                if self.path.stat().st_size > MAX_BYTES:
                    lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()[-KEEP_LINES:]
                    tmp = self.path.with_suffix(".tmp")
                    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    os.replace(tmp, self.path)
            except OSError:
                pass

    def _all(self) -> list[dict[str, Any]]:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return []
        if self._cache and self._cache[0] == mtime:
            return self._cache[1]
        items = []
        with self.lock:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            try:
                items.append(json.loads(line))
            except ValueError:
                continue
        items.reverse()
        self._cache = (mtime, items)
        return items

    def query(self, limit: int = 50, offset: int = 0, q: str = "", verdict: str = "") -> dict[str, Any]:
        items = self._all()
        if verdict:
            items = [i for i in items if i.get("verdict") == verdict]
        if q:
            ql = q.lower()
            items = [i for i in items if ql in (i.get("file", "") + " " + i.get("name", "") + " " + i.get("sha256", "")
                                                + " " + i.get("user", "") + " " + i.get("guild", "")).lower()]
        limit = max(1, min(200, limit))
        return {"total": len(items), "items": items[offset:offset + limit]}

    def stats(self) -> dict[str, Any]:
        items = self._all()
        day = time.time() - 86400
        out: dict[str, Any] = {"total": len(items), "last24h": sum(1 for i in items if i.get("t", 0) >= day), "verdicts": {}}
        for i in items:
            out["verdicts"][i.get("verdict", "?")] = out["verdicts"].get(i.get("verdict", "?"), 0) + 1
        return out
