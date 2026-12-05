"""Sandbox worker for the VPS host (outside Pelican).

The bot runs inside a Pelican server container, where Docker is not available. This small HTTP service runs
directly on the host, receives jars from the bot and runs them in the sandbox (service.py -> orchestrator.py).

Security:
  * Every request must carry an HMAC-SHA256 signature made with SANDBOX_SECRET (shared only with the bot) over
    method, path, query, a timestamp (replay window 5 min), a random nonce and the SHA-256 of the body. Each signature
    is accepted only once (replay cache).
  * Only source addresses in SANDBOX_ALLOW (default: Docker/Pelican networks + localhost) are accepted.
  * SANDBOX_PARALLEL runs at a time, at most SANDBOX_QUEUE waiting; jars are size-limited and must be zip files.
  * Stdlib only (plus `cryptography` for the per-run CA).

Endpoints (all signed):
  GET  /health                     readiness, versions, queue
  POST /run?name=&seconds=&fresh=&requester=   body = jar -> report (cached result when the file is known)
  GET  /live                       running and waiting runs with live events (admin dashboard)
  GET  /history?limit=&offset=&q=&verdict=     past runs
  GET  /report?id=                 one stored report
  POST /rerun?id=                  run a stored file again (background), returns the new run id
  POST /forget?sha=                do not reuse cached results for this file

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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import orchestrator
from .service import SandboxService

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


def sign(secret: str, method: str, target: str, ts: str, nonce: str, body_sha: str) -> str:
    """target = path plus query string exactly as sent (e.g. "/run?name=a.jar&seconds=120"); nonce = random per
    request, so two identical requests in the same second still get different signatures."""
    msg = f"{method} {target} {ts} {nonce} {body_sha}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class Worker:
    def __init__(self, service: SandboxService | None = None) -> None:
        self.secret = os.environ.get("SANDBOX_SECRET", "")
        if len(self.secret) < 32:
            raise SystemExit("SANDBOX_SECRET must be set and at least 32 characters long")
        self.service = service or SandboxService.from_env()
        self.runtime = self.service.runtime
        self.max_seconds = self.service.max_seconds
        self.max_bytes = int(os.environ.get("MAX_JAR_MB", "100")) * 1024 * 1024
        self.allow = [ipaddress.ip_network(n.strip()) for n in
                      os.environ.get("SANDBOX_ALLOW", "127.0.0.0/8,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16").split(",")
                      if n.strip()]
        self.seen: dict[str, float] = {}
        self.seen_lock = threading.Lock()

    def allowed_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.allow)

    def check(self, handler: BaseHTTPRequestHandler, body: bytes) -> bool:
        ts = handler.headers.get("X-AntiRat-Time", "")
        nonce = handler.headers.get("X-AntiRat-Nonce", "")
        got = handler.headers.get("X-AntiRat-Auth", "")
        if not 16 <= len(nonce) <= 64:
            return False
        try:
            if abs(time.time() - int(ts)) > 300:
                return False
        except ValueError:
            return False
        want = sign(self.secret, handler.command, handler.path, ts, nonce, hashlib.sha256(body).hexdigest())
        if not hmac.compare_digest(want, got):
            return False
        now = time.time()
        with self.seen_lock:
            if got in self.seen:
                return False  # replayed request
            self.seen[got] = now
            if len(self.seen) > 5000:
                self.seen = {k: v for k, v in self.seen.items() if now - v < 330}
        return True


def _requester(q: dict[str, list[str]]) -> dict:
    try:
        r = json.loads((q.get("requester") or ["{}"])[0])
        return {str(k)[:40]: str(v)[:120] for k, v in r.items()} if isinstance(r, dict) else {}
    except ValueError:
        return {}


def make_handler(w: Worker):
    svc = w.service

    class Handler(BaseHTTPRequestHandler):
        server_version = "AntiRatSandbox/2"
        sys_version = ""

        def log_message(self, fmt, *args):  # noqa: N802 - stdlib name
            log.info("%s %s", self.client_address[0], fmt % args)

        def _send(self, code: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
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
            url = urlparse(self.path)
            q = parse_qs(url.query)
            if url.path not in ("/health", "/live", "/history", "/report", "/screen", "/stats", "/endpoints"):
                self._send(404, {"error": "not found"})
                return
            if not self._guard(b""):
                return
            if url.path == "/health":
                ok, why = orchestrator.preflight(w.runtime)
                self._send(200 if ok else 503, {"ok": ok, "detail": why, "runtime": w.runtime, "waiting": svc.waiting(),
                                                "runs": svc.runs_done, "maxSeconds": w.max_seconds,
                                                "parallel": svc.parallel, "engine": orchestrator.ENGINE,
                                                "versions": orchestrator.available_versions(), "stats": svc.stats()})
            elif url.path == "/live":
                self._send(200, svc.live())
            elif url.path == "/screen":
                png = svc.screen((q.get("run") or [""])[0][:32])
                if png is None:
                    self._send(404, {"error": "no picture"})
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(png)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(png)
            elif url.path == "/stats":
                self._send(200, svc.dashboard(30))
            elif url.path == "/endpoints":
                self._send(200, svc.history.endpoints((q.get("host") or [""])[0][:120]))
            elif url.path == "/history":
                def num(k: str, d: int) -> int:
                    try:
                        return int((q.get(k) or [d])[0])
                    except ValueError:
                        return d
                self._send(200, svc.history.list(num("limit", 50), num("offset", 0), (q.get("q") or [""])[0][:100],
                                                 (q.get("verdict") or [""])[0][:20], (q.get("host") or [""])[0][:120],
                                                 (q.get("tech") or [""])[0][:60], num("since", 0), num("until", 0)))
            else:
                item = svc.history.get((q.get("id") or [""])[0][:32])
                self._send(200 if item else 404, item or {"error": "unknown run"})

        def do_POST(self):  # noqa: N802
            url = urlparse(self.path)
            q = parse_qs(url.query)
            if url.path not in ("/run", "/rerun", "/forget"):
                self._send(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length < 0 or length > w.max_bytes or (url.path == "/run" and length == 0):
                self._send(413, {"error": "jar too large or empty"})
                return
            body = self.rfile.read(length) if length else b""
            if not self._guard(body):
                return
            if url.path == "/rerun":
                try:
                    new_id = svc.rerun((q.get("id") or [""])[0][:32], _requester(q))
                    self._send(200, {"runId": new_id})
                except (KeyError, FileNotFoundError) as ex:
                    self._send(404, {"error": str(ex)})
                except RuntimeError as ex:
                    self._send(503, {"error": str(ex)})
                return
            if url.path == "/forget":
                self._send(200, {"forgotten": svc.forget((q.get("sha") or [""])[0][:64].lower())})
                return
            if not body.startswith(b"PK"):
                self._send(400, {"error": "not a jar/zip file"})
                return
            if svc.busy():
                self._send(503, {"error": "queue full"})
                return
            try:
                seconds = min(w.max_seconds, max(30, int((q.get("seconds") or [w.max_seconds])[0])))
            except ValueError:
                seconds = w.max_seconds
            name = os.path.basename((q.get("name") or ["mod.jar"])[0]) or "mod.jar"
            fresh = (q.get("fresh") or ["0"])[0] == "1"
            try:
                report = svc.run(body, name, seconds=seconds, requester=_requester(q), fresh=fresh)
                self._send(200, report)
            except Exception as ex:
                log.exception("run failed")
                self._send(500, {"error": str(ex)[:500]})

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
    log.info("AntiRat sandbox worker on %s:%d (%s, %d parallel, max %ds per run, history in %s)", bind, port, why,
             w.service.parallel, w.max_seconds, w.service.state)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
