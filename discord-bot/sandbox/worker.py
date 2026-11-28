"""Sandbox worker for the VPS host (outside Pelican).

The bot runs inside a Pelican server container, where Docker is not available. This small HTTP service runs
directly on the host, receives jars from the bot and runs them in the sandbox (orchestrator.py).

Security:
  * Every request must carry an HMAC-SHA256 signature made with SANDBOX_SECRET (shared only with the bot),
    including a timestamp (replay window 5 min) and the SHA-256 of the uploaded jar.
  * Only source addresses in SANDBOX_ALLOW (default: Docker/Pelican networks + localhost) are accepted.
  * One run at a time, at most SANDBOX_QUEUE waiting; jars are size-limited and must be zip files.
  * Stdlib only (plus `cryptography` for the per-run CA).

Config: environment or /etc/antirat-sandbox.env (see sandbox/antirat-sandbox.env.example).
Run:    python3 -m sandbox.worker      (from the discord-bot folder; systemd unit: sandbox/antirat-sandbox.service)
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import orchestrator

log = logging.getLogger("antirat.worker")


def load_env(path: str = "/etc/antirat-sandbox.env") -> None:
    """Reads the config file when started by hand. Under systemd the values already come from EnvironmentFile=
    and the file is root-only (chmod 600), so an unreadable file is simply skipped."""
    p = Path(os.environ.get("SANDBOX_ENV_FILE", path))
    if p.is_file() and os.access(p, os.R_OK):
        for raw in p.read_text().splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def sign(secret: str, method: str, path: str, ts: str, body_sha: str) -> str:
    msg = f"{method} {path} {ts} {body_sha}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class Worker:
    def __init__(self) -> None:
        self.secret = os.environ.get("SANDBOX_SECRET", "")
        if len(self.secret) < 32:
            raise SystemExit("SANDBOX_SECRET must be set and at least 32 characters long")
        self.runtime = os.environ.get("SANDBOX_RUNTIME", "runsc")
        self.max_seconds = max(30, min(600, int(os.environ.get("SANDBOX_SECONDS", "120"))))
        self.max_bytes = int(os.environ.get("MAX_JAR_MB", "25")) * 1024 * 1024
        self.allow = [ipaddress.ip_network(n.strip()) for n in
                      os.environ.get("SANDBOX_ALLOW", "127.0.0.0/8,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16").split(",")
                      if n.strip()]
        self.max_queue = int(os.environ.get("SANDBOX_QUEUE", "10"))
        self.lock = threading.Semaphore(1)
        self.waiting = 0
        self.wlock = threading.Lock()
        self.runs = 0

    def allowed_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.allow)

    def check(self, handler: BaseHTTPRequestHandler, body: bytes) -> bool:
        ts = handler.headers.get("X-AntiRat-Time", "")
        got = handler.headers.get("X-AntiRat-Auth", "")
        try:
            if abs(time.time() - int(ts)) > 300:
                return False
        except ValueError:
            return False
        path = urlparse(handler.path).path
        want = sign(self.secret, handler.command, path, ts, hashlib.sha256(body).hexdigest())
        return hmac.compare_digest(want, got)


def make_handler(w: Worker):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AntiRatSandbox/1"
        sys_version = ""

        def log_message(self, fmt, *args):  # noqa: N802 - stdlib name
            log.info("%s %s", self.client_address[0], fmt % args)

        def _send(self, code: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _guard(self, body: bytes) -> bool:
            if not w.allowed_ip(self.client_address[0]):
                self._send(403, {"error": "address not allowed"})
                return False
            if not w.check(self, body):
                self._send(401, {"error": "bad signature"})
                return False
            return True

        def do_GET(self):  # noqa: N802
            if urlparse(self.path).path != "/health":
                self._send(404, {"error": "not found"})
                return
            if not self._guard(b""):
                return
            ok, why = orchestrator.preflight(w.runtime)
            self._send(200 if ok else 503, {"ok": ok, "detail": why, "runtime": w.runtime, "waiting": w.waiting,
                                            "runs": w.runs, "maxSeconds": w.max_seconds})

        def do_POST(self):  # noqa: N802
            url = urlparse(self.path)
            if url.path != "/run":
                self._send(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > w.max_bytes:
                self._send(413, {"error": "jar too large or empty"})
                return
            body = self.rfile.read(length)
            if not self._guard(body):
                return
            if not body.startswith(b"PK"):
                self._send(400, {"error": "not a jar/zip file"})
                return
            q = parse_qs(url.query)
            seconds = min(w.max_seconds, max(30, int((q.get("seconds") or [w.max_seconds])[0])))
            name = os.path.basename((q.get("name") or ["mod.jar"])[0]) or "mod.jar"
            if not name.endswith(".jar"):
                name += ".jar"
            with w.wlock:
                if w.waiting >= w.max_queue:
                    self._send(503, {"error": "queue full"})
                    return
                w.waiting += 1
            try:
                with w.lock:
                    with tempfile.TemporaryDirectory(prefix="antirat-upload-") as tmp:
                        jar = Path(tmp) / name
                        jar.write_bytes(body)
                        report = orchestrator.run_sandbox(jar, runtime=w.runtime, seconds=seconds, name=name)
                        w.runs += 1
                self._send(200, report)
            except Exception as ex:
                log.exception("run failed")
                self._send(500, {"error": str(ex)[:500]})
            finally:
                with w.wlock:
                    w.waiting -= 1

    return Handler


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_env()
    w = Worker()
    ok, why = orchestrator.preflight(w.runtime)
    if not ok:
        log.error("Sandbox not ready: %s", why)
        return 2
    orchestrator.cleanup_leftovers()
    bind = os.environ.get("SANDBOX_BIND", "172.18.0.1")
    port = int(os.environ.get("SANDBOX_PORT", "8765"))
    srv = ThreadingHTTPServer((bind, port), make_handler(w))
    srv.daemon_threads = True
    log.info("AntiRat sandbox worker on %s:%d (%s, max %ds per run)", bind, port, why, w.max_seconds)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
