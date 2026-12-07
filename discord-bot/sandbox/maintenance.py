"""Housekeeping for the sandbox worker, run by systemd timers (see install-host.sh):

    python -m sandbox.maintenance backup     daily: copy of the history database, the last 7 are kept
    python -m sandbox.maintenance egress     daily: proves that a sandbox network has no way out (internet, host)
    python -m sandbox.maintenance mc-check   weekly: new Minecraft release? builds its image if SANDBOX_AUTO_BUILD=1
    python -m sandbox.maintenance aot        daily: AOT class cache for every runner image that has none (faster boot)
    python -m sandbox.maintenance all        all of them

Every step writes its result to SANDBOX_STATE_DIR/maintenance.json; the worker shows it in /stats ("ops"),
and the bot raises an alarm when something failed. Exit code 0 = everything fine.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

try:
    from . import orchestrator
except ImportError:  # pragma: no cover - run as a plain script
    import orchestrator  # type: ignore

HERE = Path(__file__).resolve().parent
KEEP_BACKUPS = 7
MANIFEST = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json"
FABRIC_GAME = "https://meta.fabricmc.net/v2/versions/game"


def state_dir() -> Path:
    return Path(os.environ.get("SANDBOX_STATE_DIR") or "/var/lib/antirat-sandbox")


def save(step: str, result: dict[str, Any]) -> None:
    path = state_dir() / "maintenance.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    data[step] = {**result, "time": time.time()}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1))
    tmp.replace(path)


# ------------------------------------------------------------------------------------------------ backup

def backup() -> dict[str, Any]:
    src = state_dir() / "history.db"
    if not src.is_file():
        return {"ok": True, "note": "no history yet"}
    dest_dir = state_dir() / "backups"
    dest_dir.mkdir(mode=0o700, exist_ok=True)
    dest = dest_dir / f"history-{time.strftime('%Y%m%d')}.db"
    # the online backup API gives a consistent copy while the worker keeps writing
    with sqlite3.connect(str(src)) as a, sqlite3.connect(str(dest)) as b:
        a.backup(b)
    os.chmod(dest, 0o600)
    old = sorted(dest_dir.glob("history-*.db"))[:-KEEP_BACKUPS]
    for p in old:
        p.unlink(missing_ok=True)
    return {"ok": True, "file": dest.name, "bytes": dest.stat().st_size, "kept": len(list(dest_dir.glob("history-*.db")))}


# ------------------------------------------------------------------------------------------------ egress

PROBE = r"""
import socket, json
res = {}
def tcp(name, host, port):
    try:
        s = socket.create_connection((host, port), timeout=4); s.close(); res[name] = "OPEN"
    except Exception as ex:
        res[name] = "blocked"
def dns(name, host):
    try:
        socket.getaddrinfo(host, 443); res[name] = "OPEN"
    except Exception:
        res[name] = "blocked"
tcp("internet (1.1.1.1:443)", "1.1.1.1", 443)
tcp("internet (8.8.8.8:53)", "8.8.8.8", 53)
dns("public DNS lookup", "example.com")
for gw in GATEWAYS:
    tcp("host " + gw + ":22", gw, 22)
    tcp("host " + gw + ":" + str(PORT), gw, PORT)
print(json.dumps(res))
"""


def egress() -> dict[str, Any]:
    """Starts a throw-away container on a network built exactly like a sandbox run and tries to get out."""
    name = f"{orchestrator.PREFIX}egress-{uuid.uuid4().hex[:6]}"
    bridge = "arsb" + uuid.uuid4().hex[:10]
    subnet = orchestrator._free_subnet()
    gateways = ["172.17.0.1", os.environ.get("SANDBOX_BIND", "172.18.0.1")]
    gateways.append(subnet.rsplit(".", 1)[0] + ".1")
    port = int(os.environ.get("SANDBOX_PORT", "8765"))
    code = PROBE.replace("GATEWAYS", json.dumps(sorted(set(gateways)))).replace("PORT", str(port))
    try:
        orchestrator._docker("network", "create", "--internal", "--driver", "bridge", "--subnet", subnet,
                             "--label", "antirat-sandbox=1", "-o", "com.docker.network.bridge.inhibit_ipv4=true",
                             "-o", f"com.docker.network.bridge.name={bridge}", name)
        r = orchestrator._docker("run", "--rm", "--network", name, "--read-only", "--cap-drop", "ALL",
                                 "--security-opt", "no-new-privileges", "--label", "antirat-sandbox=1",
                                 "--runtime", os.environ.get("SANDBOX_RUNTIME", "runsc"), "--user", "10002:10002",
                                 "--entrypoint", "python3", orchestrator.SINKHOLE_IMAGE, "-c", code, timeout=120, check=False)
        try:
            probes = json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "error": "probe did not run: " + (r.stderr or r.stdout)[-300:]}
    except Exception as ex:
        return {"ok": False, "error": str(ex)[:300]}
    finally:
        orchestrator._docker("network", "rm", name, check=False)
    open_ = [k for k, v in probes.items() if v == "OPEN"]
    return {"ok": not open_, "probes": probes, "open": open_}


# ------------------------------------------------------------------------------------------------ Minecraft versions

def _json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "AntiRat-sandbox (maintenance)"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read(8 * 1024 * 1024))


def built_versions() -> list[str]:
    r = orchestrator._docker("images", "--filter", "label=antirat.mc", "--format", "{{.Tag}}", check=False)
    return sorted({t for t in r.stdout.split() if re.fullmatch(r"[0-9][0-9a-z.\-]*", t)})


def mc_check() -> dict[str, Any]:
    try:
        latest = _json(MANIFEST)["latest"]["release"]
        fabric = {v["version"] for v in _json(FABRIC_GAME) if v.get("stable")}
    except Exception as ex:
        return {"ok": False, "error": f"version lookup failed: {ex}"[:300]}
    have = built_versions()
    result: dict[str, Any] = {"ok": True, "latest": latest, "built": have, "fabric": latest in fabric}
    if latest in have:
        return result
    if latest not in fabric:
        result["note"] = f"Minecraft {latest} is out, Fabric does not support it yet"
        return result
    result["new"] = latest
    if os.environ.get("SANDBOX_AUTO_BUILD", "0") != "1":
        result["note"] = f"Minecraft {latest} is out - build it with: MC_VERSIONS=\"{latest} {' '.join(have)}\" sandbox/build.sh"
        return result
    # newest first: it becomes the default image ("latest")
    env = {**os.environ, "MC_VERSIONS": " ".join([latest] + sorted(have, reverse=True))}
    r = subprocess.run(["bash", str(HERE / "build.sh")], env=env, capture_output=True, text=True, timeout=4 * 3600)
    result["built"] = built_versions()
    result["ok"] = r.returncode == 0 and latest in result["built"]
    result["note"] = f"built Minecraft {latest}" if result["ok"] else "build failed: " + (r.stderr or r.stdout)[-400:]
    if result["ok"]:
        result["aot"] = aot()  # the new image boots faster from its first run on
    return result


def aot() -> dict[str, Any]:
    """Trains the JDK 25 AOT cache for each runner image without one (a clean game start, no uploaded mod)."""
    if os.environ.get("SANDBOX_AOT", "1") == "0":
        return {"ok": True, "note": "switched off (SANDBOX_AOT=0)"}
    images = [f"{orchestrator.RUNNER_REPO}:{v}" for v in built_versions()] or [orchestrator.RUNNER_IMAGE]
    done, failed, have = [], [], []
    runtime = os.environ.get("SANDBOX_RUNTIME", "runsc")
    for image in images:
        if orchestrator.aot_file(image) is not None:
            have.append(image)
            continue
        res = orchestrator.train_aot(image, runtime)
        (done if res.get("ok") else failed).append(f"{image}: " + (f"{res.get('bytes', 0) // 1048576} MB in {res.get('seconds')} s"
                                                                   if res.get("ok") else res.get("error", "?")))
    return {"ok": not failed, "trained": done, "failed": failed, "cached": have,
            **({"error": "; ".join(failed)[:300]} if failed else {})}


STEPS = {"backup": backup, "egress": egress, "mc-check": mc_check, "aot": aot}


def main(argv: list[str]) -> int:
    wanted = list(STEPS) if not argv or argv[0] == "all" else argv
    failed = 0
    for step in wanted:
        if step not in STEPS:
            print(f"unknown step {step} - known: {', '.join(STEPS)}, all", file=sys.stderr)
            return 2
        try:
            res = STEPS[step]()
        except Exception as ex:
            res = {"ok": False, "error": str(ex)[:300]}
        save(step, res)
        failed += not res.get("ok")
        print(f"{'OK  ' if res.get('ok') else 'FAIL'} {step}: {json.dumps(res)[:400]}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
