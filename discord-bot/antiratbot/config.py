"""Configuration from environment variables and an optional .env file (no extra dependency)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), value)


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name, "").strip().lower()
    return default if not v else v in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _audio_url(url: str) -> str:
    """Direct https link to an audio file (Discord shows its inline player), else empty."""
    url = url.strip()
    path = url.split("?", 1)[0].lower()
    return url if url.startswith("https://") and path.endswith((".mp3", ".ogg", ".wav", ".m4a", ".flac")) else ""


def _invite(url: str) -> str:
    url = url.strip()
    return url if url.startswith(("https://discord.gg/", "https://discord.com/invite/")) else ""


@dataclass(frozen=True)
class Config:
    token: str
    guild_id: int | None
    github_repo: str
    github_token: str
    data_dir: Path
    max_jar_mb: int
    sandbox_enabled: bool
    sandbox_runtime: str
    sandbox_seconds: int
    sandbox_per_user_hour: int
    sandbox_auto: bool
    sandbox_url: str
    sandbox_secret: str
    sandbox_parallel: int
    virustotal_key: str
    link_scan: bool
    user_install: bool
    public_mode: bool
    community_invite: str
    dashboard_enabled: bool
    dashboard_bind: str
    dashboard_port: int
    dashboard_url: str
    alarm_sound: bool
    alarm_sound_url: str
    dashboard_admins: tuple[int, ...]
    dashboard_tls_cert: str
    dashboard_tls_key: str

    @property
    def max_jar_bytes(self) -> int:
        return self.max_jar_mb * 1024 * 1024

    @staticmethod
    def load(base: Path) -> "Config":
        _load_dotenv(base / ".env")
        token = os.environ.get("DISCORD_TOKEN", "").strip()
        if not token:
            raise SystemExit("DISCORD_TOKEN is not set (copy .env.example to .env and fill it in).")
        gid = os.environ.get("GUILD_ID", "").strip()
        data = Path(os.environ.get("DATA_DIR", "data"))
        if not data.is_absolute():
            data = base / data
        data.mkdir(parents=True, exist_ok=True)
        return Config(
            token=token,
            guild_id=int(gid) if gid.isdigit() else None,
            github_repo=os.environ.get("GITHUB_REPO", "DebugSticq/AntiRat").strip(),
            github_token=os.environ.get("GITHUB_TOKEN", "").strip(),
            data_dir=data,
            max_jar_mb=_int("MAX_JAR_MB", 100),
            sandbox_enabled=_bool("SANDBOX_ENABLED", False),
            sandbox_runtime=os.environ.get("SANDBOX_RUNTIME", "runsc").strip() or "runsc",
            sandbox_seconds=max(30, min(600, _int("SANDBOX_SECONDS", 120))),
            sandbox_per_user_hour=max(1, _int("SANDBOX_PER_USER_HOUR", 3)),
            sandbox_auto=_bool("SANDBOX_AUTO", True),
            sandbox_url=os.environ.get("SANDBOX_URL", "").strip().rstrip("/"),
            sandbox_secret=os.environ.get("SANDBOX_SECRET", "").strip(),
            virustotal_key=os.environ.get("VIRUSTOTAL_API_KEY", "").strip(),
            link_scan=_bool("LINK_SCAN", True),
            user_install=_bool("USER_INSTALL", True),
            public_mode=_bool("PUBLIC_MODE", False),
            community_invite=_invite(os.environ.get("COMMUNITY_INVITE", "https://discord.gg/ySzwkwPMbE")),
            sandbox_parallel=max(1, min(8, _int("SANDBOX_PARALLEL", 1))),
            dashboard_enabled=_bool("DASHBOARD_ENABLED", False),
            dashboard_bind=os.environ.get("DASHBOARD_BIND", "127.0.0.1").strip() or "127.0.0.1",
            dashboard_port=_int("DASHBOARD_PORT", 8080),
            dashboard_url=os.environ.get("DASHBOARD_URL", "").strip().rstrip("/"),
            alarm_sound=_bool("ALARM_SOUND", True),
            alarm_sound_url=_audio_url(os.environ.get("ALARM_SOUND_URL", "")),
            dashboard_admins=tuple(int(x) for x in os.environ.get("DASHBOARD_ADMINS", "").replace(" ", "").split(",")
                                   if x.isdigit()),
            dashboard_tls_cert=os.environ.get("DASHBOARD_TLS_CERT", "").strip(),
            dashboard_tls_key=os.environ.get("DASHBOARD_TLS_KEY", "").strip(),
        )
