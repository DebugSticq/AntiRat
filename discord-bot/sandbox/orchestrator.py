"""Runs one jar in the isolated sandbox and returns a JSON report.

Isolation (every run is a fresh set of throw-away containers):
  * Internal Docker network without a gateway: no route to the internet, the host or the LAN.
  * The only other machine on that network is the sinkhole (fake DNS/HTTP/HTTPS that only logs and never forwards).
  * Runner: gVisor runtime (runsc) if available, read-only root file system, no capabilities, no-new-privileges,
    non-root user, memory/CPU/PID limits, tmpfs for everything writable, hard timeout, removed afterwards.
  * Only three bind mounts: the jar (read-only), the per-run CA certificate (read-only, no key) and an output folder.
  * No secrets: the bot token and anything else from the host never enter the containers. All "secrets" inside
    are random decoys created for this run.

CLI for testing on the server:   python -m sandbox.orchestrator path/to/mod.jar [--runtime runc] [--seconds 90]
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import io
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any

RUNNER_IMAGE = os.environ.get("SANDBOX_RUNNER_IMAGE", "antirat-sandbox-runner:latest")
SINKHOLE_IMAGE = os.environ.get("SANDBOX_SINKHOLE_IMAGE", "antirat-sandbox-sinkhole:latest")
DOCKER = os.environ.get("SANDBOX_DOCKER", "docker")
MAX_EVENTS_BYTES = 20 * 1024 * 1024
PREFIX = "antirat-sb-"

# Hosts the game itself talks to (the decoy token going there is expected, not theft).
GAME_HOSTS = re.compile(r"(^|\.)(minecraftservices\.com|mojang\.com|minecraft\.net|xboxlive\.com|live\.com|"
                        r"microsoft\.com|microsoftonline\.com|realms\.minecraft\.net|fabricmc\.net)$", re.I)
SUSPICIOUS_TAGS = {"webhook", "telegram", "paste", "upload", "tunnel", "ip-lookup", "code-host"}
# Commands the game itself runs for hardware/system info (OSHI, JNA, LWJGL) - never counted against a mod.
SYSTEM_INFO = re.compile(r"^(/s?bin/|/usr/s?bin/)?(ldconfig|uname|lscpu|id|getconf|nproc|lsb_release|xrandr|glxinfo|"
                         r"cat /proc/|dmidecode|lshw|udevadm|lsblk|df|free|hostname|whoami|locale)(\s|$)")
SHELLS = re.compile(r"(^|[/\\\s])(sh|bash|zsh|dash|cmd(\.exe)?|powershell(\.exe)?|pwsh|curl|wget|nc|ncat|python3?|"
                    r"perl|ruby|osascript|reg(\.exe)?|schtasks|crontab|systemctl|chmod|wscript|cscript|mshta|"
                    r"rundll32|certutil|bitsadmin)(\s|$)", re.I)


# ------------------------------------------------------------------------------------------- helpers

def _docker(*args: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([DOCKER, *args], capture_output=True, text=True, timeout=timeout, check=check)


def preflight(runtime: str) -> tuple[bool, str]:
    """Checks Docker, the runtime and both images before the bot enables the sandbox."""
    if shutil.which(DOCKER) is None:
        return False, "docker not found"
    try:
        info = json.loads(_docker("info", "--format", "{{json .}}", timeout=20).stdout)
    except Exception as ex:
        return False, f"docker not usable: {ex}"
    runtimes = set((info.get("Runtimes") or {}).keys())
    if runtime not in runtimes:
        return False, f"runtime '{runtime}' not installed (available: {', '.join(sorted(runtimes))})"
    for image in (RUNNER_IMAGE, SINKHOLE_IMAGE):
        if _docker("image", "inspect", image, check=False, timeout=20).returncode != 0:
            return False, f"image {image} missing - build it with sandbox/build.sh"
    note = "gVisor" if runtime == "runsc" else f"runtime {runtime} (gVisor recommended)"
    versions = available_versions()
    if versions:
        note += ", Minecraft " + ", ".join(versions)
    return True, note


def make_ca(directory: Path) -> None:
    """Throw-away CA for this run: ca.pem (shared with the runner) + ca.key (sinkhole only)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"AntiRat Sandbox CA {uuid.uuid4().hex[:8]}")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / "ca.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))


def make_canaries() -> dict[str, str]:
    """Random fake secrets. If any of them shows up in network traffic, the mod stole it."""
    def b64url(n: int) -> str:
        return base64.urlsafe_b64encode(secrets.token_bytes(n)).decode().rstrip("=")

    header = b64url(18)
    honeytoken = "eyJ" + header + ".eyJ" + b64url(90) + "." + b64url(32)
    discord = random.choice("MNO") + "".join(random.choices(string.ascii_letters + string.digits, k=23)) + \
        "." + b64url(4)[:6] + "." + b64url(28)[:38]
    return {
        "session token": honeytoken,
        "Discord token": discord,
        "browser password": "Canary-" + secrets.token_hex(10),
        "launcher refresh token": "M.C" + secrets.token_hex(3) + "_BAY." + b64url(60),
        "wallet seed": " ".join(random.choice(["apple", "river", "stone", "cloud", "piano", "tiger", "laser",
                                               "ocean", "candle", "maple", "rocket", "violet"]) for _ in range(12))
        + " " + secrets.token_hex(4),
    }


def _free_subnet() -> str:
    used = set()
    try:
        out = _docker("network", "ls", "-q", timeout=20).stdout.split()
        if out:
            for n in json.loads(_docker("network", "inspect", *out, timeout=30).stdout):
                for c in (n.get("IPAM", {}).get("Config") or []):
                    if c.get("Subnet"):
                        used.add(c["Subnet"])
    except Exception:
        pass
    for _ in range(200):
        cand = f"10.{random.randint(200, 250)}.{random.randint(0, 255)}.0/24"
        if cand not in used:
            return cand
    raise RuntimeError("no free subnet for the sandbox network")


# ------------------------------------------------------------------------------------- dependencies

BUILTIN = {"minecraft", "fabricloader", "java", "fabric-api", "fabric", "quilt_loader"}
ALIASES = {"cloth-config2": "cloth-config", "yet_another_config_lib_v3": "yacl", "fabric-language-kotlin": "fabric-language-kotlin",
           "owo": "owo-lib", "geckolib3": "geckolib", "architectury": "architectury-api", "rei": "rei"}
MAX_DEPS = 8
MAX_DEP_BYTES = 40 * 1024 * 1024


RUNNER_REPO = RUNNER_IMAGE.split(":")[0]


def _vtuple(v: str) -> tuple:
    out = []
    for part in re.split(r"[.+-]", v):
        if part.isdigit():
            out.append(int(part))
        else:
            break
    return tuple(out)


def _cmp(a: str, b: str) -> int:
    ta, tb = _vtuple(a), _vtuple(b)
    n = max(len(ta), len(tb))
    ta, tb = ta + (0,) * (n - len(ta)), tb + (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def _single(pred: str, v: str) -> bool:
    pred = pred.strip()
    if pred in ("", "*"):
        return True
    m = re.match(r"^(>=|<=|>|<|=|~|\^)?\s*(.+)$", pred)
    op, ref = m.group(1) or "=", m.group(2).strip()
    if "x" in ref.lower().split(".") or ref.endswith(".*"):
        prefix = [p for p in re.split(r"\.", ref) if p.lower() not in ("x", "*")]
        return list(map(str, _vtuple(v)))[:len(prefix)] == prefix
    c = _cmp(v, ref)
    rt = _vtuple(ref)
    return {"=": c == 0 or (len(rt) < len(_vtuple(v)) and _vtuple(v)[:len(rt)] == rt and op == "="),
            ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0,
            "~": c >= 0 and _vtuple(v)[:2] == rt[:2], "^": c >= 0 and _vtuple(v)[:1] == rt[:1]}[op]


def version_matches(dep, v: str) -> bool:
    """Fabric 'depends' value: string (space = AND) or list of strings (OR)."""
    if dep is None:
        return True
    alts = dep if isinstance(dep, list) else [dep]
    return any(all(_single(p, v) for p in str(a).split()) for a in alts)


def available_versions() -> list[str]:
    try:
        tags = _docker("image", "ls", RUNNER_REPO, "--format", "{{.Tag}}", timeout=20).stdout.split()
    except Exception:
        return []
    return sorted({t for t in tags if re.match(r"^\d+(\.\d+)+$", t)}, key=_vtuple, reverse=True)


def mod_minecraft_dep(jar: Path):
    try:
        with zipfile.ZipFile(jar) as z:
            meta = json.loads(z.read("fabric.mod.json").decode("utf-8", "replace"))
        return (meta.get("depends") or {}).get("minecraft")
    except Exception:
        return None


def choose_image(jar: Path) -> tuple[str, str, bool]:
    """(image, minecraft version, matches). Picks the newest sandbox image the mod declares support for."""
    versions = available_versions()
    dep = mod_minecraft_dep(jar)
    for v in versions:
        if version_matches(dep, v):
            return f"{RUNNER_REPO}:{v}", v, True
    default = image_mc_version()
    return RUNNER_IMAGE, default, dep is None


def image_mc_version() -> str:
    try:
        out = _docker("image", "inspect", "--format", "{{index .Config.Labels \"antirat.mc\"}}", RUNNER_IMAGE,
                      timeout=20).stdout.strip()
        if out and out != "<no value>":
            return out
    except Exception:
        pass
    return os.environ.get("SANDBOX_MC_VERSION", "26.3")


def required_constraints(jar: Path) -> dict:
    try:
        with zipfile.ZipFile(jar) as z:
            return json.loads(z.read("fabric.mod.json").decode("utf-8", "replace")).get("depends") or {}
    except Exception:
        return {}


def required_mods(jar: Path) -> list[str]:
    try:
        with zipfile.ZipFile(jar) as z:
            meta = json.loads(z.read("fabric.mod.json").decode("utf-8", "replace"))
            nested = {Path(n).name for n in z.namelist() if n.startswith("META-INF/jars/") and n.endswith(".jar")}
    except Exception:
        return []
    deps = meta.get("depends") or {}
    out = []
    for dep in deps:
        if dep in BUILTIN or dep.startswith("fabric-") and dep.endswith(("-api", "-api-v1", "-api-v2", "-v1", "-v2", "-v3")):
            continue
        if any(dep.replace("_", "-") in n.replace("_", "-") for n in nested):
            continue  # shipped inside the jar
        out.append(dep)
    return out[:MAX_DEPS]


def fetch_dependencies(jar: Path, dest: Path, mc: str) -> tuple[list[Path], list[str]]:
    """Downloads required mods from Modrinth (trusted source, SHA-512 verified) so the uploaded mod can load."""
    got, missing = [], []
    ua = {"User-Agent": "antirat-sandbox (github.com/DebugSticq/AntiRat)"}
    constraints = required_constraints(jar)
    for dep in required_mods(jar):
        slug = ALIASES.get(dep, dep)
        try:
            q = urllib.parse.urlencode({"loaders": json.dumps(["fabric"]), "game_versions": json.dumps([mc])})
            req = urllib.request.Request(f"https://api.modrinth.com/v2/project/{urllib.parse.quote(slug)}/version?{q}",
                                         headers=ua)
            with urllib.request.urlopen(req, timeout=20) as r:
                versions = json.loads(r.read())
            if not versions:
                missing.append(dep)
                continue
            # prefer a version that satisfies the mod's constraint (e.g. "1.3.2" or ">=1.3"), else the newest
            want = constraints.get(dep)
            chosen = next((v for v in versions if version_matches(want, re.sub(r"^[^0-9]*", "", v["version_number"]))),
                          versions[0])
            f = next((x for x in chosen["files"] if x.get("primary")), chosen["files"][0])
            if f.get("size", 0) > MAX_DEP_BYTES:
                missing.append(dep)
                continue
            with urllib.request.urlopen(urllib.request.Request(f["url"], headers=ua), timeout=60) as r:
                data = r.read(MAX_DEP_BYTES + 1)
            if hashlib.sha512(data).hexdigest() != f["hashes"]["sha512"]:
                missing.append(dep)
                continue
            target = dest / ("dep-" + re.sub(r"[^A-Za-z0-9._-]", "_", f["filename"]))
            target.write_bytes(data)
            got.append(target)
        except Exception:
            missing.append(dep)
    return got, missing


# ------------------------------------------------------------------------------------------- the run

def run_sandbox(jar: Path, *, runtime: str = "runsc", seconds: int = 120, extra_mods: list[Path] | None = None,
                name: str | None = None, fetch_deps: bool = True) -> dict[str, Any]:
    jar = Path(jar).resolve()
    display = re.sub(r"[^A-Za-z0-9._ +()-]", "_", os.path.basename(name or jar.name))[:100] or "mod.jar"
    if not display.lower().endswith(".jar"):
        display += ".jar"
    image, mc, fits = choose_image(jar)
    if not fits:
        need = mod_minecraft_dep(jar)
        have = ", ".join(available_versions()) or image_mc_version()
        return {"file": display, "modName": display, "verdict": "failed", "seconds": 0, "minecraft": "",
                "summary": f"Built for Minecraft {need} - the sandbox has {have}. Its code was not run.",
                "token": {"read": False, "readBy": [], "sent": []}, "canariesSent": [], "http": [], "dns": [], "tcp": [],
                "files": [], "processes": [], "drops": [], "dependencies": {"added": [], "missing": []},
                "game": {"started": False, "reachedTitle": False, "crash": "", "crashDetails": [],
                         "unsupportedVersion": str(need)}}
    run_id = uuid.uuid4().hex[:12]
    work = Path(tempfile.mkdtemp(prefix=PREFIX))
    os.chmod(work, 0o700)
    net = f"{PREFIX}{run_id}"
    sink_name, runner_name = f"{net}-sinkhole", f"{net}-runner"
    started = time.time()
    try:
        mods = work / "mods"
        mods.mkdir()
        shutil.copy2(jar, mods / display)
        for m in extra_mods or []:
            shutil.copy2(m, mods / m.name)
        deps_got, deps_missing = (fetch_dependencies(jar, mods, mc) if fetch_deps else ([], []))
        for p in mods.iterdir():
            os.chmod(p, 0o444)
        os.chmod(mods, 0o555)
        make_ca(work / "ca-sinkhole")
        (work / "ca-runner").mkdir()
        shutil.copy2(work / "ca-sinkhole" / "ca.pem", work / "ca-runner" / "ca.pem")
        os.chmod(work / "ca-runner" / "ca.pem", 0o444)
        os.chmod(work / "ca-sinkhole" / "ca.key", 0o444)  # readable by the sinkhole's user (container only)
        for d in ("out", "log"):
            (work / d).mkdir()
            os.chmod(work / d, 0o777)
        canaries = make_canaries()
        (work / "canaries.json").write_text(json.dumps(canaries))

        subnet = _free_subnet()
        base = ipaddress.ip_network(subnet)
        sink_ip, runner_ip = str(base.network_address + 2), str(base.network_address + 3)
        # --internal: no route out of this network. inhibit_ipv4: the host gets no address on this bridge, so the
        # sandbox cannot reach services on the host either (SSH, panel, the worker). The bridge name starts with
        # "arsb" so the host firewall rule from install-host.sh (iptables -I INPUT -i arsb+ -j DROP) also applies.
        bridge = "arsb" + run_id[:10]
        _docker("network", "create", "--internal", "--driver", "bridge", "--subnet", subnet,
                "--label", "antirat-sandbox=1", "-o", "com.docker.network.bridge.enable_icc=true",
                "-o", "com.docker.network.bridge.inhibit_ipv4=true", "-o", f"com.docker.network.bridge.name={bridge}",
                net)

        common = ["--network", net, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                  "--label", "antirat-sandbox=1", "--log-driver", "none"]
        # The sinkhole only parses network traffic (it never runs the mod) and needs low ports -> default runtime.
        _docker("run", "-d", "--name", sink_name, *common, "--ip", sink_ip,
                "--runtime", os.environ.get("SANDBOX_SINKHOLE_RUNTIME", "runc"), "--user", "10002:10002", "--memory", "256m", "--pids-limit", "128",
                "--cpus", "0.5", "--tmpfs", "/tmp:size=64m,noexec,nosuid,mode=1777",
                "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
                "-e", f"SB_IP={sink_ip}", "-v", f"{work / 'ca-sinkhole'}:/ca:ro", "-v", f"{work / 'log'}:/log:rw",
                SINKHOLE_IMAGE)
        _wait_for(lambda: (work / "log" / "sinkhole.jsonl").is_file() and
                  "ready" in (work / "log" / "sinkhole.jsonl").read_text(errors="replace"), 20)

        env = {"SB_SECONDS": str(seconds), "SB_TOKEN": canaries["session token"],
               "SB_DISCORD": canaries["Discord token"], "SB_PASSWORD": canaries["browser password"],
               "SB_REFRESH": canaries["launcher refresh token"], "SB_SEED": canaries["wallet seed"],
               "SB_USERNAME": "Player" + str(random.randint(100, 9999))}
        env_args = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
        # Own resolv.conf: every name is resolved by the sinkhole (bypasses Docker's embedded DNS completely).
        (work / "resolv.conf").write_text(f"nameserver {sink_ip}\noptions ndots:0 attempts:1 timeout:2\n")
        os.chmod(work / "resolv.conf", 0o444)
        _docker("run", "-d", "--name", runner_name, *common, "--ip", runner_ip,
                "-v", f"{work / 'resolv.conf'}:/etc/resolv.conf:ro",
                "--runtime", runtime, "--user", "10001:10001", "--memory", "3g", "--memory-swap", "3g",
                "--cpus", "2", "--pids-limit", "1024", "--ulimit", "nofile=8192:8192", "--shm-size", "256m",
                "--tmpfs", "/tmp:size=1g,exec,nosuid,mode=1777", "--tmpfs", "/home/player:size=256m,nosuid,uid=10001,gid=10001",
                "--tmpfs", "/sb/game:size=1g,exec,nosuid,uid=10001,gid=10001",
                "-v", f"{mods}:/sb/mods:ro", "-v", f"{work / 'ca-runner'}:/sb/ca:ro", "-v", f"{work / 'out'}:/sb/out:rw",
                *env_args, image, "run")
        try:
            _docker("wait", runner_name, timeout=seconds + 120)
        except subprocess.TimeoutExpired:
            pass
        _docker("rm", "-f", runner_name, check=False)
        time.sleep(1)  # let the sinkhole write its last lines
        report = build_report(jar, work, canaries, seconds, time.time() - started)
        report["file"] = display
        report["minecraft"] = mc
        report["dependencies"] = {"added": [p.name[4:] for p in deps_got], "missing": deps_missing}
        return report
    finally:
        _docker("rm", "-f", runner_name, sink_name, check=False, timeout=60)
        _docker("network", "rm", net, check=False, timeout=60)
        if os.environ.get("SANDBOX_KEEP") == "1":  # debugging only: keep the run folder
            print(f"kept run folder: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


def _wait_for(cond, timeout: float) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if cond():
                return
        except OSError:
            pass
        time.sleep(0.3)
    raise RuntimeError("sinkhole did not start")


def cleanup_leftovers() -> None:
    """Removes containers/networks of runs that were interrupted (e.g. bot crash)."""
    ids = _docker("ps", "-aq", "--filter", "label=antirat-sandbox=1", check=False).stdout.split()
    if ids:
        _docker("rm", "-f", *ids, check=False)
    nets = _docker("network", "ls", "-q", "--filter", "label=antirat-sandbox=1", check=False).stdout.split()
    if nets:
        _docker("network", "rm", *nets, check=False)


# ------------------------------------------------------------------------------------------ analysis

def _read_jsonl(path: Path, limit: int = MAX_EVENTS_BYTES) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        data = f.read(limit)
    for line in data.splitlines():
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except ValueError:
            continue
    return out


def _payloads(body: bytes) -> list[bytes]:
    """The body itself plus the contents of zip archives inside it (rats often zip what they steal)."""
    out = [body]
    for m in re.finditer(rb"PK\x03\x04", body):
        try:
            with zipfile.ZipFile(io.BytesIO(body[m.start():])) as z:
                for info in z.infolist()[:200]:
                    if info.file_size < 5 * 1024 * 1024:
                        out.append(z.read(info))
        except Exception:
            continue
        break
    return out


def _contains(blobs: list[bytes], secret: str) -> bool:
    variants = {secret.encode(), base64.b64encode(secret.encode()), base64.urlsafe_b64encode(secret.encode()),
                secret[::-1].encode()}
    for v in list(variants):
        variants.add(v.rstrip(b"="))
    return any(v in b for b in blobs for v in variants if len(v) >= 12)


SENSITIVE = [
    ("Discord token store", re.compile(r"/(discord|discordcanary|discordptb|Lightcord)/.*(leveldb|Local Storage)", re.I)),
    ("browser passwords", re.compile(r"(Login Data|logins\.json|key4\.db|signons)", re.I)),
    ("browser cookies", re.compile(r"(/Cookies$|cookies\.sqlite)", re.I)),
    ("browser key", re.compile(r"Local State$", re.I)),
    ("Minecraft launcher accounts", re.compile(r"(launcher_accounts|launcher_profiles|accounts\.json|"
                                               r"microsoft_accounts)", re.I)),
    ("crypto wallet", re.compile(r"(wallet|Exodus|electrum|Atomic|Guarda|Coinomi|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn)", re.I)),
    ("Telegram session", re.compile(r"TelegramDesktop|tdata", re.I)),
    ("SSH keys", re.compile(r"/\.ssh/", re.I)),
    ("system accounts", re.compile(r"^/etc/(passwd|shadow)$")),
    ("other mods", re.compile(r"^/sb/game/mods/")),
]
NOISE_WRITES = re.compile(r"^(/tmp/|/sb/game/(logs|config|saves|crash-reports|screenshots|debug|data|\.fabric|resourcepacks)/|"
                          r"/sb/game/options\.txt$|/home/player/\.(java|cache|local/share/fonts|config/fontconfig)/|/sb/out/)")
PERSIST = re.compile(r"(/\.config/autostart/|/\.config/systemd/|/etc/cron|/\.bashrc$|/\.profile$|/\.zshrc$|"
                     r"Start Menu/Programs/Startup|/LaunchAgents/|/sb/game/mods/)", re.I)


def build_report(jar: Path, work: Path, canaries: dict[str, str], seconds: int, took: float) -> dict[str, Any]:
    events = _read_jsonl(work / "out" / "events.jsonl")
    sink = _read_jsonl(work / "log" / "sinkhole.jsonl")
    status = {}
    try:
        status = json.loads((work / "out" / "status.json").read_text())
    except (OSError, ValueError):
        pass

    # ---- network (sinkhole = ground truth, the mod cannot fake it)
    http, dns, tcp, canaries_sent, token_sent, tls_errors = [], [], [], [], [], 0
    for e in sink:
        t = e.get("type")
        if t == "dns":
            name = str(e.get("name", ""))
            if name and not GAME_HOSTS.search(name) and name not in dns:
                dns.append(name)
        elif t in ("http", "tcp"):
            try:
                body = base64.b64decode(e.get("body") or "")
            except Exception:
                body = b""
            blob = _payloads(body + json.dumps(e.get("headers", {})).encode() + str(e.get("path", "")).encode())
            host = str(e.get("host", ""))
            game = bool(GAME_HOSTS.search(host))
            for what, secret in canaries.items():
                if not _contains(blob, secret):
                    continue
                if what == "session token":
                    if not game:
                        token_sent.append({"host": host or f"port {e.get('port')}", "path": e.get("path", "")})
                else:
                    canaries_sent.append({"what": what, "host": host or f"port {e.get('port')}", "path": e.get("path", "")})
            if t == "http" and not game:
                http.append({"method": e.get("method"), "host": host, "path": e.get("path", ""), "tag": e.get("tag", ""),
                             "bytes": e.get("bodyLen", 0)})
            elif t == "tcp":
                tcp.append({"host": "sinkhole", "port": e.get("port"), "bytes": e.get("bodyLen", 0)})
        elif t == "tls_error":
            tls_errors += 1

    # ---- in-game observations (observer agent)
    token_reads, files, procs, drops, sockets, errors = [], [], [], [], [], []
    for e in events:
        t = e.get("type")
        by = e.get("by") or ""
        if t == "token" and by:
            token_reads.append(by)
        elif t == "file":
            path = str(e.get("path", ""))
            if path and not path.startswith("/"):
                path = "/sb/game/" + path  # JFR reports paths relative to the game directory as given
            what = next((name for name, rx in SENSITIVE if rx.search(path)), "")
            if e.get("op") == "write":
                if PERSIST.search(path) or not NOISE_WRITES.search(path) and not path.startswith("/sb/game/"):
                    drops.append(path)
            elif what:
                files.append({"path": path, "what": what, "by": by, "sensitive": True})
        elif t == "process":
            cmd = str(e.get("cmd", "")).strip()
            # only programs started from a mod's code count (the game itself runs system-info tools)
            if by and not SYSTEM_INFO.match(cmd):
                procs.append({"cmd": cmd, "by": by})
        elif t == "socket" and by and e.get("op") == "send":
            sockets.append({"host": e.get("host"), "port": e.get("port"), "by": by})
        elif t == "error":
            errors.append(e.get("what"))

    # ---- verdict
    reasons_bad, reasons_sus = [], []
    if token_sent:
        reasons_bad.append("sent the decoy session token to " + ", ".join(sorted({s["host"] for s in token_sent})))
    for c in canaries_sent:
        reasons_bad.append(f"sent the fake {c['what']} to {c['host']}")
    shell = [p for p in procs if SHELLS.search(p.get("cmd", ""))]
    if shell:
        reasons_bad.append("started " + ", ".join(sorted({p['cmd'].split()[0].split('/')[-1] for p in shell if p['cmd']})))
    persist = [d for d in drops if PERSIST.search(d)]
    if persist:
        reasons_bad.append("wrote autostart/persistence files")
    posts = [h for h in http if h["tag"] in ("webhook", "telegram", "paste", "upload") and h["method"] in ("POST", "PUT")]
    if posts and not reasons_bad:
        reasons_bad.append("uploaded data to " + ", ".join(sorted({h["host"] for h in posts})))
    if files:
        reasons_sus.append("read " + ", ".join(sorted({f["what"] for f in files})))
    tagged = sorted({h["tag"] for h in http if h["tag"] in SUSPICIOUS_TAGS})
    if tagged:
        reasons_sus.append("contacted " + ", ".join(tagged) + " services")
    downloads = [h for h in http if re.search(r"\.(jar|exe|dll|ps1|bat|vbs|sh|py|zip)(\?|$)", h["path"] or "", re.I)]
    if downloads:
        reasons_sus.append("tried to download " + ", ".join(sorted({h['path'].split('/')[-1][:40] for h in downloads})))
    if procs and not shell:
        reasons_sus.append("started external programs")
    if token_reads and not token_sent:
        reasons_sus.append("asked for the session token")
    if tcp:
        reasons_sus.append("opened raw connections on port " + ", ".join(str(t["port"]) for t in tcp[:5]))

    started_ok = bool(status.get("started"))
    crash = str(status.get("crash", ""))
    details = [d for d in status.get("crashDetails", []) if d][:8]
    not_loaded = bool(re.search(r"Mod resolution|Incompatible mod|requires (version|any version)", crash + " ".join(details)))
    if reasons_bad:
        verdict, summary = "malicious", "The mod " + "; ".join(reasons_bad) + "."
    elif reasons_sus:
        verdict, summary = "suspicious", "The mod " + "; ".join(reasons_sus) + "."
    elif not_loaded:
        text = crash + " " + " ".join(details)
        mc_need = re.search(r"depends minecraft @ \[([^\]]+)\]", text)
        dep_need = sorted({d for d in re.findall(r"depends ([A-Za-z0-9_.-]+) @", text) if d != "minecraft"})
        if mc_need:
            why = f"it needs Minecraft {mc_need.group(1)}"
        elif dep_need:
            why = "it needs " + ", ".join(dep_need[:4]) + " in a version that could not be provided"
        else:
            why = "missing dependency or other Minecraft version"
        verdict, summary = "failed", f"Fabric could not load the mod ({why}), so its code never ran."
    elif not started_ok or (not status.get("reachedTitle") and not reasons_sus and not token_reads):
        verdict, summary = "failed", "The game did not start properly, so the mod could not be observed." + (
            f" ({crash[:200]})" if crash else "")
    else:
        verdict = "nothing"
        summary = ("No token theft, data upload, hidden program or suspicious connection was observed while the game "
                   "was running. Rats can wait longer or only act on certain servers - this is not a guarantee.")
    return {
        "file": jar.name, "modName": status.get("modName") or jar.name, "verdict": verdict, "summary": summary,
        "seconds": int(took),
        "token": {"read": bool(token_reads), "readBy": sorted(set(token_reads)), "sent": token_sent},
        "canariesSent": canaries_sent, "http": http[:200], "dns": dns[:200], "tcp": tcp[:50],
        "files": files[:100], "processes": procs[:50], "drops": drops[:100], "sockets": sockets[:100],
        "tlsErrors": tls_errors, "observerErrors": errors[:10],
        "game": {"started": started_ok, "reachedTitle": bool(status.get("reachedTitle")),
                 "bootSeconds": status.get("bootSeconds"), "crash": status.get("crash", ""), "crashDetails": details, "gl": status.get("gl", ""), "backend": status.get("backend", ""),
                 "exitCode": status.get("exitCode")},
    }


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Run a mod jar in the AntiRat sandbox")
    ap.add_argument("jar", type=Path)
    ap.add_argument("--runtime", default=os.environ.get("SANDBOX_RUNTIME", "runsc"))
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--cleanup", action="store_true", help="only remove leftovers of interrupted runs")
    a = ap.parse_args(argv)
    if a.cleanup:
        cleanup_leftovers()
        return 0
    ok, why = preflight(a.runtime)
    if not ok:
        print("preflight failed:", why, file=sys.stderr)
        return 2
    print(json.dumps(run_sandbox(a.jar, runtime=a.runtime, seconds=a.seconds), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
