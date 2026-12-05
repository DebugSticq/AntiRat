"""Runs the harmless test mods (sandbox/test-rats) through the running sandbox worker and checks every verdict.

    sudo python3 discord-bot/sandbox/testsuite.py              # all test mods, one after another
    sudo python3 discord-bot/sandbox/testsuite.py -j 2 clipper # selected mods, two at a time

Reads SANDBOX_SECRET / SANDBOX_BIND / SANDBOX_PORT from /etc/antirat-sandbox.env (that is why it needs root).
Builds the test mods first if test-rats/out is missing (with the local JDK, or in a temporary JDK container).
Runs are always fresh (no cache) and are stored in the history like any other scan. Exit code 0 = all as expected.
Only uses the standard library, so it runs on the host without the bot's virtualenv.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
RATS = HERE / "test-rats"


def load_env(path: str) -> dict[str, str]:
    env: dict[str, str] = {}
    p = Path(path)
    try:
        text = p.read_text() if p.is_file() else ""
    except OSError:  # not root: the systemd timer passes the settings as environment variables instead
        text = ""
    if text:
        for raw in text.splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                env[k.strip()] = v.strip().strip('"').strip("'")
    return {**env, **{k: v for k, v in os.environ.items() if k.startswith("SANDBOX_")}}


def build() -> None:
    if shutil.which("javac") and shutil.which("jar"):
        subprocess.run(["bash", str(RATS / "build.sh")], check=True)
        return
    print("no local JDK - building the test mods in a temporary eclipse-temurin:21-jdk container")
    subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{RATS}:/w", "-w", "/w",
                    "eclipse-temurin:21-jdk", "bash", "build.sh"], check=True)


def local_source(host: str) -> tuple[str, int] | None:
    """When the worker listens on an address of this machine (e.g. the Docker bridge 172.18.0.1), connect FROM that
    address. Otherwise Linux may pick the public IP as source, which SANDBOX_ALLOW (rightly) rejects."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((host, 0))
        return (host, 0)
    except OSError:
        return None


def run_one(url: str, secret: str, jar: Path, seconds: int, timeout: int) -> dict:
    body = jar.read_bytes()
    query = urllib.parse.urlencode({"name": jar.name, "seconds": seconds, "fresh": 1,
                                    "requester": json.dumps({"name": "testsuite"})})
    target = "/run?" + query
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    msg = f"POST {target} {ts} {nonce} {hashlib.sha256(body).hexdigest()}".encode()
    sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    u = urllib.parse.urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout, source_address=local_source(u.hostname))
    try:
        conn.request("POST", target, body=body, headers={
            "Content-Type": "application/java-archive", "X-AntiRat-Time": ts, "X-AntiRat-Nonce": nonce,
            "X-AntiRat-Auth": sig})
        r = conn.getresponse()
        data = r.read()
        if r.status != 200:
            return {"verdict": "error", "summary": f"HTTP {r.status}: {data[:300].decode(errors='replace')}"}
        return json.loads(data)
    except (OSError, http.client.HTTPException, ValueError) as ex:
        return {"verdict": "error", "summary": str(ex)}
    finally:
        conn.close()


def check(mod: str, report: dict, exp: dict) -> list[str]:
    problems = []
    if report.get("verdict") != exp.get("verdict"):
        problems.append(f"verdict {report.get('verdict')}, expected {exp.get('verdict')}")
    summary = str(report.get("summary", "")).lower()
    for s in exp.get("summary", []):
        if s.lower() not in summary:
            problems.append(f"summary lacks '{s}'")
    for field in exp.get("nonempty", []):
        if not report.get(field):
            problems.append(f"no {field}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mods", nargs="*", help="test mod ids (default: all), e.g. clipper time-bomb")
    ap.add_argument("-j", "--parallel", type=int, default=1, help="runs at the same time (max. SANDBOX_PARALLEL)")
    ap.add_argument("--seconds", type=int, default=60, help="observation time per mod (default 60)")
    ap.add_argument("--env", default="/etc/antirat-sandbox.env")
    ap.add_argument("--url", help="worker URL (default from SANDBOX_BIND / SANDBOX_PORT)")
    ap.add_argument("--rebuild", action="store_true", help="build the test mods again")
    a = ap.parse_args()

    env = load_env(a.env)
    secret = env.get("SANDBOX_SECRET", "")
    if len(secret) < 32:
        print(f"SANDBOX_SECRET not found - run as root or point --env to the sandbox config", file=sys.stderr)
        return 2
    url = a.url or f"http://{env.get('SANDBOX_BIND', '127.0.0.1')}:{env.get('SANDBOX_PORT', '8765')}"
    expected = json.loads((RATS / "expected.json").read_text())
    if a.rebuild or not any((RATS / "out").glob("*.jar")):
        build()
    jars = {p.stem.removeprefix("antirat-test-"): p for p in sorted((RATS / "out").glob("antirat-test-*.jar"))}
    wanted = a.mods or sorted(expected)
    missing = [m for m in wanted if m not in jars or m not in expected]
    if missing:
        print("unknown test mod(s): " + ", ".join(missing) + " - known: " + ", ".join(sorted(expected)), file=sys.stderr)
        return 2

    timeout = int(env.get("SANDBOX_BOOT_SECONDS", "240")) + a.seconds + 600 * len(wanted)
    print(f"{len(wanted)} test mods -> {url}, {a.seconds}s each, {a.parallel} at a time\n")
    failed, t0, results = 0, time.time(), []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.parallel)) as pool:
        futures = {pool.submit(run_one, url, secret, jars[m], a.seconds, timeout): m for m in wanted}
        for fut in concurrent.futures.as_completed(futures):
            mod = futures[fut]
            report = fut.result()
            problems = check(mod, report, expected[mod])
            failed += bool(problems)
            results.append({"mod": mod, "verdict": report.get("verdict"), "expected": expected[mod].get("verdict"),
                            "ok": not problems, "problems": problems, "seconds": int(report.get("seconds") or 0),
                            "runId": report.get("runId")})
            mark = "OK  " if not problems else "FAIL"
            print(f"{mark} {mod:16} {str(report.get('verdict')):11} {int(report.get('seconds') or 0):>4}s  "
                  + ("; ".join(problems) if problems else ""))
            if problems:
                print(f"     {str(report.get('summary', ''))[:300]}")
            sys.stdout.flush()
    print(f"\n{len(wanted) - failed}/{len(wanted)} as expected ({int(time.time() - t0)}s)")
    # the dashboard overview shows the last result
    state = Path(env.get("SANDBOX_STATE_DIR") or "/var/lib/antirat-sandbox")
    try:
        (state / "testsuite.json").write_text(json.dumps({
            "time": time.time(), "total": len(wanted), "passed": len(wanted) - failed, "seconds": int(time.time() - t0),
            "results": sorted(results, key=lambda r: r["mod"])}))
    except OSError as ex:
        print(f"(result not saved for the dashboard: {ex})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
