"""Small JSON state file: ids of created channels/roles/emojis, stats, update markers."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any


class Storage:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        try:
            self.data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    def get(self, *keys: str, default: Any = None) -> Any:
        node: Any = self.data
        for k in keys:
            if not isinstance(node, dict) or k not in node:
                return default
            node = node[k]
        return node

    def set(self, *keys: str, value: Any) -> None:
        with self._lock:
            node = self.data
            for k in keys[:-1]:
                node = node.setdefault(k, {})
            node[keys[-1]] = value
            self._save()

    def incr(self, *keys: str, by: int = 1) -> int:
        with self._lock:
            node = self.data
            for k in keys[:-1]:
                node = node.setdefault(k, {})
            node[keys[-1]] = int(node.get(keys[-1], 0)) + by
            self._save()
            return node[keys[-1]]

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    # Guild-scoped helpers -------------------------------------------------------
    def channel_id(self, guild_id: int, key: str) -> int | None:
        return self.get("guilds", str(guild_id), "channels", key)

    def role_id(self, guild_id: int, key: str) -> int | None:
        return self.get("guilds", str(guild_id), "roles", key)
