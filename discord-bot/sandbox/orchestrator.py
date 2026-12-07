"""Runs one jar in the isolated sandbox and returns a JSON report.

Isolation (every run is a fresh set of throw-away containers):
  * Internal Docker network without a gateway: no route to the internet, the host or the LAN.
  * The only other machine on that network is the sinkhole (fake DNS/HTTP/HTTPS that only logs and never forwards).
  * Runner: gVisor runtime (runsc) if available, read-only root file system, no capabilities, no-new-privileges,
    non-root user, memory/CPU/PID limits, tmpfs for everything writable, hard timeout, removed afterwards.
  * Only three bind mounts: the jar (read-only), the per-run CA certificate (read-only, no key) and an output folder.
  * No secrets: the bot token and anything else from the host never enter the containers. All "secrets" inside
    are random decoys created for this run.

Detection (see runner/Observe.java and runner/launch.py): the game joins a prepared world, time bombs are skipped,
mods see a Windows profile full of decoys, file probes and failed program starts are logged, and the observer log is
HMAC-chained with a key the mod never sees. The sinkhole capture (network) remains the ground truth.

CLI for testing on the server:   python -m sandbox.orchestrator path/to/mod.jar [--runtime runc] [--seconds 90]
"""
from __future__ import annotations

import base64
import datetime
import gzip
import hmac
import zlib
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

try:
    from . import official, staticscan
except ImportError:  # run as a script / from the sandbox folder
    import official  # type: ignore[no-redef]
    import staticscan  # type: ignore[no-redef]

RUNNER_IMAGE = os.environ.get("SANDBOX_RUNNER_IMAGE", "antirat-sandbox-runner:latest")
SINKHOLE_IMAGE = os.environ.get("SANDBOX_SINKHOLE_IMAGE", "antirat-sandbox-sinkhole:latest")
DOCKER = os.environ.get("SANDBOX_DOCKER", "docker")
MAX_EVENTS_BYTES = 20 * 1024 * 1024
PREFIX = "antirat-sb-"
# Bump when detection changes: cached results of older engines are not reused.
ENGINE = "12"
BOOT_SECONDS = int(os.environ.get("SANDBOX_BOOT_SECONDS", "240"))

# Hosts the game itself talks to (the decoy token going there is expected, not theft).
GAME_HOSTS = re.compile(r"(^|\.)(minecraftservices\.com|mojang\.com|minecraft\.net|xboxlive\.com|live\.com|"
                        r"microsoft\.com|microsoftonline\.com|realms\.minecraft\.net|fabricmc\.net)$", re.I)
SUSPICIOUS_TAGS = {"webhook", "telegram", "paste", "upload", "tunnel", "ip-lookup", "code-host", "websocket"}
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


BIP39 = (Path(__file__).resolve().parent / "bip39_english.txt").read_text().split()
PW_WORDS = ["Schokolade", "Fussball", "Minecraft", "Sommer", "Pizza", "Dragon", "Hamster", "Banane", "Gaming", "Sonne",
            "Tiger", "Kevin", "Bayern", "Pokemon", "Hasenbau", "Blume", "Rakete", "Lieblings", "Winter", "Shadow"]


def make_seed() -> str:
    """A valid 12-word BIP39 mnemonic (128 bit entropy + 4 bit SHA-256 checksum) - wallets and checksum-checking
    stealers accept it, nobody can derive anything real from it."""
    entropy = secrets.token_bytes(16)
    bits = int.from_bytes(entropy, "big") << 4 | hashlib.sha256(entropy).digest()[0] >> 4
    return " ".join(BIP39[(bits >> (11 * (11 - i))) & 0x7FF] for i in range(12))


def make_password() -> str:
    """Looks like a person's password (word, year, symbol), unique per run."""
    sep = random.choice(["", "_", ".", ""])
    pw = random.choice(PW_WORDS) + sep + random.choice(PW_WORDS).lower() + str(random.randint(1995, 2013)) + random.choice("!?#$*.")
    return pw + "".join(random.choices(string.ascii_lowercase + string.digits, k=max(0, 16 - len(pw))))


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
        "browser password": make_password(),
        "launcher refresh token": "M.C" + secrets.token_hex(3) + "_BAY." + b64url(60),
        "wallet seed": make_seed(),
        "browser cookie": secrets.token_hex(24).upper(),
        "credit card": "4" + "".join(random.choices(string.digits, k=15)),
        "wallet private key": secrets.token_hex(32),
        "seed phrase picture": "xmp.did:" + str(uuid.uuid4()).upper(),  # looks like a normal image document id
        "Steam login": secrets.token_hex(20),
        "typed /login password": make_password(),  # typed into the game chat once (chat/command loggers)
    }


FIRST_NAMES = ["Lukas", "Leon", "Finn", "Jonas", "Paul", "Elias", "Noah", "Ben", "Felix", "Tim", "Niklas", "Julian",
               "Luis", "Max", "Moritz", "Jan", "David", "Tom", "Emma", "Mia", "Lena", "Laura", "Anna", "Lea"]
MC_WORDS = ["Frost", "Shadow", "Dark", "Pixel", "Craft", "Blaze", "Storm", "Night", "Ender", "Creeper", "Lava", "Wolf",
            "Ninja", "Gamer", "Miner", "Diamond", "Sky", "Ice", "Fire", "Turbo"]
# Mainboard/NIC vendor prefixes of real gaming PCs (Docker's own 02:42:... is a giveaway)
MAC_PREFIXES = ["D8:BB:C1", "00:D8:61", "18:C0:4D", "B4:2E:99", "04:D9:F5", "2C:F0:5D", "A8:A1:59", "FC:34:97"]


def make_identity() -> dict[str, str]:
    """A different, believable person and PC for every run (fixed values are easy to blocklist for rats)."""
    name = random.choice(FIRST_NAMES)
    mc = random.choice([f"{random.choice(MC_WORDS)}{random.choice(MC_WORDS)}{random.randint(1, 99)}",
                        f"{name}_{random.randint(2005, 2014)}", f"x{random.choice(MC_WORDS)}{name}x"])[:16]
    return {
        "winuser": name, "computer": "DESKTOP-" + "".join(random.choices(string.ascii_uppercase + string.digits, k=7)),
        "mcname": mc, "mcuuid": uuid.uuid4().hex,
        "mac": random.choice(MAC_PREFIXES) + ":" + ":".join(f"{random.randint(0, 255):02X}" for _ in range(3)),
        # a Deutsche Telekom home connection (84.128.0.0/10), never a data centre
        "ip": f"84.{random.randint(128, 191)}.{random.randint(1, 254)}.{random.randint(1, 254)}",
        # what the clipboard holds: a believable Bitcoin address (clippers replace it with their own)
        "clip": "bc1q" + "".join(random.choices("023456789acdefghjklmnpqrstuvwxyz", k=38)),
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


def mod_loader(jar: Path) -> str:
    """fabric | quilt | neoforge | forge | unknown (by the metadata file in the jar)."""
    try:
        with zipfile.ZipFile(jar) as z:
            names = set(z.namelist())
    except Exception:
        return "unknown"
    if "fabric.mod.json" in names:
        return "fabric"
    if "quilt.mod.json" in names:
        return "quilt"
    if "META-INF/neoforge.mods.toml" in names:
        return "neoforge"
    if "META-INF/mods.toml" in names or "mcmod.info" in names:
        return "forge"
    return "unknown"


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


UA = {"User-Agent": "antirat-sandbox (github.com/DebugSticq/AntiRat)"}
STATE_DIR = Path(os.environ.get("SANDBOX_STATE_DIR") or "/var/lib/antirat-sandbox")
VERSION_CACHE_SECONDS = 30 * 60
DEP_CACHE_FILES = 300
_versions_cache: dict[tuple[str, str], tuple[float, list]] = {}


def _modrinth_versions(slug: str, mc: str) -> list:
    """Version list of a Modrinth project (kept 30 minutes - many runs need the same libraries)."""
    key = (slug, mc)
    hit = _versions_cache.get(key)
    if hit and time.time() - hit[0] < VERSION_CACHE_SECONDS:
        return hit[1]
    q = urllib.parse.urlencode({"loaders": json.dumps(["fabric"]), "game_versions": json.dumps([mc])})
    req = urllib.request.Request(f"https://api.modrinth.com/v2/project/{urllib.parse.quote(slug)}/version?{q}", headers=UA)
    with urllib.request.urlopen(req, timeout=20) as r:
        versions = json.loads(r.read())
    _versions_cache[key] = (time.time(), versions)
    return versions


def _dep_cache() -> Path | None:
    d = STATE_DIR / "depcache"
    try:
        d.mkdir(parents=True, exist_ok=True)
        return d
    except OSError:
        return None


def _download_verified(url: str, sha512: str) -> bytes | None:
    """A Modrinth file by its SHA-512: from the local cache, else downloaded (and cached)."""
    cache = _dep_cache()
    cached = cache / f"{sha512[:128]}.jar" if cache and re.fullmatch(r"[0-9a-f]{128}", sha512) else None
    if cached is not None and cached.is_file():
        data = cached.read_bytes()
        if hashlib.sha512(data).hexdigest() == sha512:
            os.utime(cached)
            return data
        cached.unlink(missing_ok=True)
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        data = r.read(MAX_DEP_BYTES + 1)
    if hashlib.sha512(data).hexdigest() != sha512:
        return None
    if cached is not None:
        try:
            tmp = cached.with_suffix(".part")
            tmp.write_bytes(data)
            os.replace(tmp, cached)
            files = sorted(cache.glob("*.jar"), key=lambda p: p.stat().st_mtime)
            for old in files[:-DEP_CACHE_FILES]:
                old.unlink(missing_ok=True)
        except OSError:
            pass
    return data


def modrinth_file(slug: str, want, mc: str, dest: Path, prefix: str = "dep-", strict: bool = False) -> Path | None:
    """Newest Modrinth version of a project for this Minecraft version that satisfies `want` (a Fabric
    'depends' value), downloaded and SHA-512 checked. strict: None instead of the newest when nothing matches."""
    versions = _modrinth_versions(slug, mc)
    if not versions:
        return None
    chosen = next((v for v in versions if version_matches(want, re.sub(r"^[^0-9]*", "", v["version_number"]))), None)
    if chosen is None:
        if strict:
            return None
        chosen = versions[0]
    f = next((x for x in chosen["files"] if x.get("primary")), chosen["files"][0])
    if f.get("size", 0) > MAX_DEP_BYTES:
        return None
    data = _download_verified(f["url"], f["hashes"]["sha512"])
    if data is None:
        return None
    target = dest / (prefix + re.sub(r"[^A-Za-z0-9._-]", "_", f["filename"]))
    target.write_bytes(data)
    return target


def wants_newer_fabric_api(jar: Path) -> bool:
    """The mod pins a Fabric API version (">=0.168.0+26.3"). The image's copy can be older than that."""
    want = required_constraints(jar).get("fabric-api")
    alts = want if isinstance(want, list) else [want]
    return want is not None and any(str(a).strip() not in ("", "*") for a in alts)


def fetch_fabric_api(jar: Path, dest: Path, mc: str) -> Path | None:
    """A Fabric API that satisfies the mod's constraint. It replaces the copy in the image (mounted over it),
    so there is never a second Fabric API in the mods folder."""
    if not wants_newer_fabric_api(jar):
        return None
    try:
        return modrinth_file("fabric-api", required_constraints(jar).get("fabric-api"), mc, dest, prefix="", strict=True)
    except Exception as ex:
        print(f"Fabric API update for the run failed: {ex}", file=sys.stderr)
        return None


def fetch_dependencies(jar: Path, dest: Path, mc: str) -> tuple[list[Path], list[str]]:
    """Downloads required mods from Modrinth (trusted source, SHA-512 verified) so the uploaded mod can load."""
    got, missing = [], []
    constraints = required_constraints(jar)
    for dep in required_mods(jar):
        try:
            # prefer a version that satisfies the mod's constraint (e.g. "1.3.2" or ">=1.3"), else the newest
            target = modrinth_file(ALIASES.get(dep, dep), constraints.get(dep), mc, dest)
        except Exception:
            target = None
        if target is None:
            missing.append(dep)
        else:
            got.append(target)
    return got, missing


# ------------------------------------------------------------------------------------------- the run

def code_hash(jar: Path) -> str:
    """Hash over the code of a jar (every .class file and its content, sorted by name), ignoring everything else.
    A rat that is only renamed, re-zipped or got a new fabric.mod.json keeps the same code hash."""
    try:
        with zipfile.ZipFile(jar) as z:
            parts = []
            for info in z.infolist():
                if info.filename.endswith(".class") and info.file_size < 8 * 1024 * 1024:
                    parts.append((info.filename, hashlib.sha256(z.read(info)).hexdigest()))
    except Exception:
        return ""
    if len(parts) < 3:  # too little code to say "the same mod"
        return ""
    h = hashlib.sha256()
    for name, digest in sorted(parts):
        h.update(f"{name}\0{digest}\n".encode())
    return h.hexdigest()


_image_ids: dict[str, tuple[float, str]] = {}


def image_id(image: str) -> str:
    hit = _image_ids.get(image)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    r = _docker("image", "inspect", "-f", "{{.Id}}", image, check=False, timeout=30)
    iid = r.stdout.strip().split(":")[-1][:24] if r.returncode == 0 else ""
    _image_ids[image] = (time.time(), iid)
    return iid


def aot_file(image: str) -> Path | None:
    """The trained AOT class cache of this image (made by `maintenance aot`), if there is one."""
    if os.environ.get("SANDBOX_AOT", "1") == "0":
        return None
    iid = image_id(image)
    p = STATE_DIR / "aot" / f"{iid}.aot"
    return p if iid and p.is_file() and p.stat().st_size > 1024 else None


def train_aot(image: str, runtime: str = "runsc") -> dict[str, Any]:
    """Starts the game once without any uploaded mod and lets Java record which classes it loads (JDK 25 AOT
    cache). Later runs of the same image load them from the cache and boot faster. A clean run on purpose:
    no mod code may ever influence the cache."""
    iid = image_id(image)
    if not iid:
        return {"ok": False, "error": f"image {image} not found"}
    out = STATE_DIR / "aot"
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="aot-", dir=str(STATE_DIR)))
    os.chmod(tmp, 0o777)
    try:
        jar = tmp / "aot-training.jar"
        with zipfile.ZipFile(jar, "w") as z:  # an empty Fabric mod: the run needs a jar, it does nothing
            z.writestr("fabric.mod.json", json.dumps({"schemaVersion": 1, "id": "aottraining", "version": "1.0.0",
                                                      "name": "AOT training", "environment": "*"}))
        t0 = time.time()
        rep = run_sandbox(jar, runtime=runtime, seconds=20, name="aot-training.jar", fetch_deps=False,
                          aot_train_dir=tmp, image_override=image)
        made = tmp / "app.aot"
        if not made.is_file() or made.stat().st_size < 1024:
            return {"ok": False, "error": "Java wrote no AOT cache (game: " + str((rep.get("game") or {}).get("crash") or
                                                                                 rep.get("summary", ""))[:200] + ")"}
        target = out / f"{iid}.aot"
        shutil.copyfile(made, target)
        os.chmod(target, 0o444)
        for old in out.glob("*.aot"):  # caches of images that no longer exist
            if old != target and time.time() - old.stat().st_mtime > 7 * 86400:
                old.unlink(missing_ok=True)
        return {"ok": True, "image": image, "bytes": target.stat().st_size, "seconds": round(time.time() - t0)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_sandbox(jar: Path, *, runtime: str = "runsc", seconds: int = 120, extra_mods: list[Path] | None = None,
                name: str | None = None, fetch_deps: bool = True, run_id: str | None = None,
                on_progress=None, boot: int | None = None, clock_days: int = 0,
                multiplayer: bool | None = None, aot: bool = True, aot_train_dir: Path | None = None,
                image_override: str | None = None) -> dict[str, Any]:
    """on_progress(phase, work_dir) is called when the run reaches a new phase (for the live view)."""
    def progress(phase: str, where: Path | None = None) -> None:
        if on_progress:
            try:
                on_progress(phase, where)
            except Exception:
                pass

    jar = Path(jar).resolve()
    boot = boot or BOOT_SECONDS
    display = re.sub(r"[^A-Za-z0-9._ +()-]", "_", os.path.basename(name or jar.name))[:100] or "mod.jar"
    if not display.lower().endswith(".jar"):
        display += ".jar"
    loader = mod_loader(jar)
    if loader in ("neoforge", "forge"):
        # the runner images are Fabric only; a (Neo)Forge mod would not even be loaded, so don't pretend to test it
        name_ = "NeoForge" if loader == "neoforge" else "Forge"
        return {"file": display, "modName": display, "verdict": "failed", "seconds": 0, "minecraft": "",
                "summary": f"{name_} mod - the sandbox runs Fabric only. Its code was not run (the static scan still applies).",
                "token": {"read": False, "readBy": [], "sent": []}, "canariesSent": [], "http": [], "dns": [], "tcp": [],
                "files": [], "processes": [], "drops": [], "dependencies": {"added": [], "missing": []},
                "game": {"started": False, "reachedTitle": False, "crash": "", "crashDetails": [],
                         "unsupportedLoader": name_}}
    image, mc, fits = choose_image(jar)
    if image_override:
        image, mc, fits = image_override, (mc or ""), True
    if not fits:
        need = mod_minecraft_dep(jar)
        have = ", ".join(available_versions()) or image_mc_version()
        return {"file": display, "modName": display, "verdict": "failed", "seconds": 0, "minecraft": "",
                "summary": f"Built for Minecraft {need} - the sandbox has {have}. Its code was not run.",
                "token": {"read": False, "readBy": [], "sent": []}, "canariesSent": [], "http": [], "dns": [], "tcp": [],
                "files": [], "processes": [], "drops": [], "dependencies": {"added": [], "missing": []},
                "game": {"started": False, "reachedTitle": False, "crash": "", "crashDetails": [],
                         "unsupportedVersion": str(need)}}
    run_id = re.sub(r"[^a-f0-9]", "", (run_id or uuid.uuid4().hex))[:12] or uuid.uuid4().hex[:12]
    work = Path(tempfile.mkdtemp(prefix=PREFIX))
    os.chmod(work, 0o700)
    progress("preparing", work)
    net = f"{PREFIX}{run_id}"
    sink_name, runner_name = f"{net}-sinkhole", f"{net}-runner"
    started = time.time()
    try:
        mods = work / "mods"
        mods.mkdir()
        shutil.copy2(jar, mods / display)
        for m in extra_mods or []:
            shutil.copy2(m, mods / m.name)
        progress("dependencies", work)
        timings: dict[str, float] = {}
        t_deps = time.time()
        deps_got, deps_missing = (fetch_dependencies(jar, mods, mc) if fetch_deps else ([], []))
        api_dir = work / "fabric-api"
        api_dir.mkdir()
        fabric_api = fetch_fabric_api(jar, api_dir, mc) if fetch_deps else None
        if fabric_api is not None:
            os.chmod(fabric_api, 0o444)
        os.chmod(api_dir, 0o555)
        timings["dependencies"] = round(time.time() - t_deps, 1)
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
        aes_key = secrets.token_bytes(32)  # the decoy "Local State" key (Chrome/Discord AES-GCM), see runner/decoys.py
        (work / "aeskey").write_text(aes_key.hex())  # for the live bait status (host side only)
        ident = make_identity()
        (work / "identity.json").write_text(json.dumps(ident))
        # Key for the observer's HMAC chain: read and deleted by the agent before any mod code runs.
        log_key = secrets.token_bytes(32)
        (work / "key").mkdir()
        os.chmod(work / "key", 0o777)
        (work / "key" / "k").write_bytes(log_key)
        os.chmod(work / "key" / "k", 0o666)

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
                  "--label", "antirat-sandbox=1"]
        # The sinkhole only parses network traffic (it never runs the mod) and needs low ports -> default runtime.
        _docker("run", "-d", "--name", sink_name, *common, "--log-driver", "none", "--ip", sink_ip,
                "--runtime", os.environ.get("SANDBOX_SINKHOLE_RUNTIME", "runc"), "--user", "10002:10002", "--memory", "256m", "--pids-limit", "128",
                "--cpus", "0.5", "--tmpfs", "/tmp:size=64m,noexec,nosuid,mode=1777",
                "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
                "-e", f"SB_IP={sink_ip}", "-e", f"SB_PUBLIC_IP={ident['ip']}", "-e", f"SB_MCNAME={ident['mcname']}",
                "-e", f"SB_MCUUID={ident['mcuuid']}", "-e", f"SB_WINUSER={ident['winuser']}",
                "-e", f"SB_CLOCK_DAYS={int(clock_days)}",
                "-v", f"{work / 'ca-sinkhole'}:/ca:ro", "-v", f"{work / 'log'}:/log:rw",
                "-v", f"{work / 'out'}:/runner:ro",  # the observer's clock skew (out/skew) for the Date header
                SINKHOLE_IMAGE)
        _wait_for(lambda: (work / "log" / "sinkhole.jsonl").is_file() and
                  "ready" in (work / "log" / "sinkhole.jsonl").read_text(errors="replace"), 20)

        env = {"SB_SECONDS": str(seconds), "SB_BOOT": str(boot), "SB_TOKEN": canaries["session token"],
               "SB_WINDOWS": os.environ.get("SANDBOX_WINDOWS", "1"), "SB_WORLD": os.environ.get("SANDBOX_WORLD", "1"),
               "SB_DISCORD": canaries["Discord token"], "SB_PASSWORD": canaries["browser password"],
               "SB_REFRESH": canaries["launcher refresh token"], "SB_SEED": canaries["wallet seed"],
               "SB_COOKIE": canaries["browser cookie"], "SB_CARD": canaries["credit card"],
               "SB_WALLETKEY": canaries["wallet private key"], "SB_IMAGE": canaries["seed phrase picture"],
               "SB_STEAM": canaries["Steam login"],
               "SB_CHATPW": canaries["typed /login password"], "SB_AESKEY": aes_key.hex(),
               "SB_USERNAME": ident["mcname"], "SB_UUID": ident["mcuuid"], "SB_WINUSER": ident["winuser"],
               "SB_COMPUTER": ident["computer"], "SB_CLIP": ident["clip"]}
        # Optional fake multiplayer join: a local server inside the runner, reached under a well-known address
        if multiplayer is None:
            multiplayer = os.environ.get("SANDBOX_MULTIPLAYER", "0") == "1"
        if clock_days:
            env["SB_CLOCK_DAYS"] = str(int(clock_days))
        if os.environ.get("SANDBOX_QUIET_STOP", "1") == "1" and aot_train_dir is None:
            env["SB_QUIET"] = os.environ.get("SANDBOX_QUIET_SECONDS", "60")
        aot_mount: list[str] = []
        if aot_train_dir is not None:
            env["SB_AOT_TRAIN"] = "1"
            aot_mount = ["-v", f"{aot_train_dir}:/sb/aot-out:rw"]
        elif aot:
            cache = aot_file(image)
            if cache is not None:
                aot_mount = ["-v", f"{cache}:/sb/aot/app.aot:ro"]
                timings["aotCache"] = 1
        mp_host = re.sub(r"[^A-Za-z0-9.-]", "", os.environ.get("SANDBOX_MP_HOST", "mc.hypixel.net"))[:80] or "mc.hypixel.net"
        mp_args: list[str] = []
        if multiplayer:
            env.update({"SB_MULTIPLAYER": "1", "SB_MP_HOST": mp_host,
                        "SB_MP_SERVER": "vanilla" if os.environ.get("SANDBOX_MP_SERVER", "minestom") == "vanilla" else "minestom"})
            parent = mp_host.split(".", 1)[1] if mp_host.count(".") >= 2 else ""
            for h in {mp_host, parent} - {""}:
                mp_args += ["--add-host", f"{h}:127.0.0.1"]
        memory = "4500m" if multiplayer else "3g"
        env_args = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
        # Own resolv.conf: every name is resolved by the sinkhole (bypasses Docker's embedded DNS completely).
        (work / "resolv.conf").write_text(f"nameserver {sink_ip}\noptions ndots:0 attempts:1 timeout:2\n")
        os.chmod(work / "resolv.conf", 0o444)
        # The runner's own output (launcher errors, not the game) is kept small and read back for the report.
        _docker("run", "-d", "--name", runner_name, *common, "--ip", runner_ip,
                "--hostname", ident["computer"], "--mac-address", ident["mac"],
                "--log-driver", "json-file", "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
                "-v", f"{work / 'resolv.conf'}:/etc/resolv.conf:ro",
                "--runtime", runtime, "--user", "10001:10001", "--memory", memory, "--memory-swap", memory, *mp_args,
                "--cpus", "2", "--pids-limit", "1024", "--ulimit", "nofile=8192:8192", "--shm-size", "256m",
                "--tmpfs", "/tmp:size=1g,exec,nosuid,mode=1777", "--tmpfs", "/home/player:size=256m,nosuid,uid=10001,gid=10001",
                "--tmpfs", "/sb/game:size=1g,exec,nosuid,uid=10001,gid=10001",
                "-v", f"{mods}:/sb/mods:ro", "-v", f"{work / 'ca-runner'}:/sb/ca:ro", "-v", f"{work / 'out'}:/sb/out:rw",
                "-v", f"{work / 'key'}:/sb/key:rw",
                *(["-v", f"{fabric_api}:/opt/mc/extra-mods/fabric-api.jar:ro"] if fabric_api is not None else []),
                *aot_mount, *env_args, image, "run")
        timings["prepare"] = round(time.time() - started, 1)
        t_run = time.time()
        progress("running", work)
        early = wait_runner(runner_name, work, canaries, aes_key, seconds + boot + 120 + (180 if multiplayer else 0))
        runner = runner_state(runner_name, canaries)
        if early:
            runner["stoppedEarly"] = early
        _docker("rm", "-f", runner_name, check=False)
        timings["run"] = round(time.time() - t_run, 1)
        t_an = time.time()
        progress("analysing", work)
        time.sleep(1)  # let the sinkhole write its last lines
        report = build_report(jar, work, canaries, seconds, time.time() - started, log_key=log_key, runner=runner,
                              aes_key=aes_key)
        if report.get("modName") in ("", jar.name):
            report["modName"] = display
        report["runId"] = run_id
        report["engine"] = ENGINE
        report["file"] = display
        report["minecraft"] = mc
        report["dependencies"] = {"added": [p.name[4:] for p in deps_got] + ([fabric_api.name] if fabric_api else []),
                                  "missing": deps_missing}
        off = official.check(jar, ALIASES)
        if off:
            report["official"] = off
            sus, notes = official.findings(off)
            add_findings(report, sus=sus, notes=notes)
        g = report.get("game") or {}
        timings["boot"] = g.get("worldAt") or g.get("titleAt") or None
        timings["analyse"] = round(time.time() - t_an, 1)
        timings["total"] = round(time.time() - started, 1)
        if (report.get("game") or {}).get("quietStop"):
            timings["quietStop"] = 1
        report["timings"] = timings
        return report
    finally:
        _docker("rm", "-f", runner_name, sink_name, check=False, timeout=60)
        _docker("network", "rm", net, check=False, timeout=60)
        if os.environ.get("SANDBOX_KEEP") == "1":  # debugging only: keep the run folder
            print(f"kept run folder: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


EARLY_STOP_GRACE = 10  # seconds to keep watching after the first stolen decoy (more uploads usually follow)


def wait_runner(name: str, work: Path, canaries: dict[str, str], aes_key: bytes | None, timeout: float) -> str:
    """Waits for the runner to finish - or stops it early once a decoy value has left the sandbox (the verdict is
    certain then; the rest of the observation would only cost time). Returns why it stopped early, else ""."""
    end = time.time() + timeout
    seen_at = None
    early = os.environ.get("SANDBOX_EARLY_STOP", "1") == "1"
    while time.time() < end:
        st = _docker("inspect", "-f", "{{.State.Running}}", name, check=False, timeout=20).stdout.strip()
        if st != "true":
            return ""
        if early and seen_at is None:
            sink = _read_jsonl(work / "log" / "sinkhole.jsonl", 4 * 1024 * 1024)
            sent = _baits_sent(work, sink, canaries, aes_key)
            if sent:
                seen_at = time.time()
                what = sorted(sent)[0]
                reason = f"stopped early: the {what} had left the sandbox"
        if seen_at and time.time() - seen_at >= EARLY_STOP_GRACE:
            _docker("stop", "-t", "25", name, check=False, timeout=60)
            return reason
        time.sleep(2)
    _docker("stop", "-t", "25", name, check=False, timeout=60)
    return ""


def add_findings(report: dict[str, Any], bad: list[str] | None = None, sus: list[str] | None = None,
                 notes: list[str] | None = None) -> None:
    """Findings that come after the run (official-file check, family match): reasons, verdict and summary."""
    bad, sus, notes = bad or [], sus or [], notes or []
    reasons = report.setdefault("reasons", [])
    reasons.extend([{"text": r, "level": "bad", "points": 10} for r in bad] + [{"text": r, "level": "warn", "points": 3} for r in sus]
                   + [{"text": n, "level": "info", "points": 0} for n in notes])
    report.setdefault("notes", []).extend(notes)
    v = report.get("verdict")
    if bad and v != "malicious":
        report["verdict"], report["summary"] = "malicious", "The mod " + "; ".join(bad) + "."
    elif bad:
        report["summary"] = report.get("summary", "").rstrip(".") + "; " + "; ".join(bad) + "."
    elif sus and v == "nothing":
        report["verdict"], report["summary"] = "suspicious", "The mod " + "; ".join(sus) + "."
    elif sus and v == "suspicious":
        report["summary"] = report.get("summary", "").rstrip(".") + "; " + "; ".join(sus) + "."


def runner_state(name: str, canaries: dict[str, str]) -> dict[str, Any]:
    """Exit code, Docker error and the last lines of the runner's own output (decoy values masked)."""
    out: dict[str, Any] = {}
    try:
        st = _docker("inspect", "-f", "{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.Error}}", name, check=False,
                     timeout=20).stdout.strip()
        code, oom, err = (st.split("|", 2) + ["", "", ""])[:3]
        out = {"exitCode": int(code) if code.lstrip("-").isdigit() else None, "oom": oom == "true", "error": err[:300]}
        logs = _docker("logs", "--tail", "40", name, check=False, timeout=20)
        text = (logs.stdout + logs.stderr)[-6000:]
        for secret in canaries.values():
            text = text.replace(secret, "•••")
        out["log"] = [l[:300] for l in text.splitlines()
                      if l.strip() and "Error loading config file" not in l][-40:]  # docker CLI noise
    except Exception as ex:
        out["error"] = f"could not inspect the runner: {ex}"[:300]
    return out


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


_B64 = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")


def _inflate(data: bytes) -> list[bytes]:
    out = []
    for fn in (gzip.decompress, zlib.decompress, lambda d: zlib.decompress(d, -15)):
        try:
            res = fn(data)
            if res:
                out.append(res[:8 * 1024 * 1024])
        except Exception:
            continue
    return out


def _zip_members(data: bytes) -> list[bytes]:
    out = []
    for m in re.finditer(rb"PK\x03\x04", data):
        try:
            with zipfile.ZipFile(io.BytesIO(data[m.start():])) as z:
                for info in z.infolist()[:200]:
                    if info.file_size < 5 * 1024 * 1024:
                        out.append(z.read(info))
        except Exception:
            continue
        break
    return out


BODY_TEXT = 4000      # characters of a request body kept in the report
BODY_REQUESTS = 80    # requests whose body is kept (the rest only as size)


def _printable(b: bytes) -> str | None:
    """Text if the bytes are (almost) readable UTF-8, else None."""
    if not b:
        return None
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        t = b.decode("latin-1")
        if sum(ch.isprintable() or ch in "\r\n\t" for ch in t) < 0.95 * len(t):
            return None
    if sum(ch.isprintable() or ch in "\r\n\t" for ch in t) < 0.9 * len(t):
        return None
    return t


def body_view(body: bytes, headers: dict | None = None) -> dict:
    """What a request carried, readable for the dashboard: the body as text (pretty JSON), plus the readable
    layers a rat wrapped inside (base64, gzip, URL-encoding, zip members). Binary data is shown as hex."""
    if not body:
        return {}
    out: dict[str, Any] = {}
    text = _printable(body)
    if text is not None:
        stripped = text.strip()
        if stripped[:1] in "{[":
            try:
                text = json.dumps(json.loads(stripped), indent=1, ensure_ascii=False)
            except ValueError:
                pass
        out["body"] = text[:BODY_TEXT]
        if len(text) > BODY_TEXT:
            out["bodyCut"] = True
    else:
        out["bodyHex"] = body[:192].hex(" ")
        kind = ("zip archive" if body[:2] == b"PK" else "gzip data" if body[:2] == b"\x1f\x8b"
                else "PNG picture" if body[:4] == b"\x89PNG" else "JPEG picture" if body[:3] == b"\xff\xd8\xff"
                else "binary data")
        out["binary"] = kind
    layers, seen = [], {text or ""}
    for layer in _payloads(body)[1:40]:
        t = _printable(layer)
        if t and t not in seen and len(t.strip()) >= 8 and not any(t in x for x in seen):
            seen.add(t)
            layers.append(t[:1200])
        if len(layers) >= 4:
            break
    if layers:
        out["layers"] = layers
    return out


def _payloads(body: bytes) -> list[bytes]:
    """The body plus everything a rat might have wrapped the loot in: zip archives, gzip/zlib/deflate,
    base64 blobs inside JSON or forms, URL-encoding and JSON escapes (rats rarely send raw text)."""
    out, queue, seen = [], [body], set()
    while queue and len(out) < 300:
        b = queue.pop()
        h = hashlib.sha1(b).digest()
        if h in seen or not b:
            continue
        seen.add(h)
        out.append(b)
        queue.extend(_zip_members(b))
        if len(b) < 4 * 1024 * 1024:
            if b[:2] == b"\x1f\x8b" or b[:1] in (b"\x78",):
                queue.extend(_inflate(b))
            if b"%" in b:
                try:
                    queue.append(urllib.parse.unquote_to_bytes(b.replace(b"+", b" ")))
                except Exception:
                    pass
            if b"\\/" in b or b"\\u00" in b:
                queue.append(b.replace(b"\\/", b"/").replace(b"\\u0022", b'"'))
            for m in list(_B64.finditer(b))[:50]:
                chunk = m.group(0)
                for dec in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        d = dec(chunk + b"=" * (-len(chunk) % 4))
                        if len(d) >= 12:
                            queue.append(d)
                            queue.extend(_inflate(d))
                        break
                    except Exception:
                        continue
    return out


def _needles(secret: str) -> set[bytes]:
    raw = secret.encode()
    out = {raw, raw[::-1], base64.b64encode(raw), base64.urlsafe_b64encode(raw), raw.hex().encode(),
           raw.hex().upper().encode(), urllib.parse.quote(secret, safe="").encode()}
    return {v.rstrip(b"=") for v in out} | out


def _decrypt_v10(blobs: list[bytes], key: bytes | None, canaries: dict[str, str]) -> list[bytes]:
    """Stolen Windows browser/Discord files hold our decoys AES-GCM encrypted ("v10" + nonce + ciphertext + tag):
    decrypt every candidate with the run's key so a raw copy of Cookies or Login Data is recognised too."""
    if not key:
        return []
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    gcm, out = AESGCM(key), []
    lengths = sorted({len(v.encode()) for v in canaries.values()} | {len(v.encode()) + 32 for v in canaries.values()})
    for b in blobs:
        for m in list(re.finditer(rb"v10", b))[:400]:
            start = m.end()
            for n in lengths:
                chunk = b[start:start + 12 + n + 16]
                if len(chunk) < 12 + n + 16:
                    continue
                try:
                    out.append(gcm.decrypt(chunk[:12], chunk[12:], None))
                    break
                except Exception:
                    continue
    return out


def _picture_needles(work: Path) -> list[bytes]:
    """Byte samples of the decoy pictures (written by the runner before the game starts)."""
    try:
        raw = json.loads((work / "out" / "decoy-images.json").read_text()[:200_000])
        return [bytes.fromhex(x) for x in raw if isinstance(x, str) and len(x) == 48][:60]
    except (OSError, ValueError):
        return []


def _has_picture(blobs: list[bytes], needles: list[bytes]) -> bool:
    return bool(needles) and any(n in b for b in blobs for n in needles)


def _contains(blobs: list[bytes], secret: str) -> bool:
    needles = [n for n in _needles(secret) if len(n) >= 12]
    if any(n in b for b in blobs for n in needles):
        return True
    # single-byte XOR, a favourite of skids: search for the XORed secret instead of decoding every blob 255 times
    raw = secret.encode()[:48]
    small = [b for b in blobs if len(b) <= 512 * 1024]
    if len(raw) >= 12 and small:
        for k in range(1, 256):
            needle = bytes(c ^ k for c in raw)
            if any(needle in b for b in small):
                return True
    return False


SEP = r"[/\\]"
SENSITIVE = [
    ("Discord token store", re.compile(SEP + r"(discord|discordcanary|discordptb|Lightcord)" + SEP + r".*(leveldb|Local Storage)", re.I)),
    ("browser passwords", re.compile(r"(Login Data|logins\.json|key4\.db|signons)", re.I)),
    ("browser cookies", re.compile(SEP + r"Cookies$|cookies\.sqlite", re.I)),
    ("browser key", re.compile(r"Local State$", re.I)),
    ("Minecraft launcher accounts", re.compile(r"(launcher_accounts|launcher_profiles|accounts\.json|"
                                               r"microsoft_accounts)", re.I)),
    ("browser autofill / cards", re.compile(r"Web Data$|formhistory\.sqlite", re.I)),
    ("browser history", re.compile(SEP + r"History$|places\.sqlite", re.I)),
    ("wallet extension", re.compile(r"Local Extension Settings" + SEP + r"(nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|"
                                    r"hnfanknocfeofbddgcijnmhnfnkdnaad|ibnejdfjmmkpcnlpebklmnkoeoihofec|fhbohimaelbohpjbbldcngcnapndodjp|"
                                    r"fnjhmkhhmkbjkkabndcnnogagogbneec)", re.I)),
    ("crypto wallet", re.compile(r"(wallet|Exodus|electrum|Atomic|Guarda|Coinomi|MetaMask|keystore|Armory|Monero|"
                                 r"WalletWasabi|liberty\.jaxx|Binance|Bitcoin|Litecoin|Zcash|private_key)", re.I)),
    ("Steam login", re.compile(r"Steam" + SEP + r"(config" + SEP + r"(loginusers|config)\.vdf|ssfn)", re.I)),
    ("pictures / screenshots", re.compile(SEP + r"(Pictures|Desktop|OneDrive|Documents)" + SEP + r".*\.(png|jpe?g)$", re.I)),
    ("seed phrase file", re.compile(r"seed\.txt$", re.I)),
    ("Telegram session", re.compile(r"TelegramDesktop|Telegram Desktop|tdata", re.I)),
    ("SSH keys", re.compile(SEP + r"\.ssh" + SEP, re.I)),
    ("system accounts", re.compile(r"^/etc/(passwd|shadow)$")),
    ("saved passwords file", re.compile(r"passwords\.txt$", re.I)),
    ("other mods", re.compile(r"^/sb/game/mods/")),
]
NOISE_WRITES = re.compile(r"^(/tmp/|/sb/game/(logs|config|saves|crash-reports|screenshots|debug|data|\.fabric|resourcepacks)/|"
                          r"/sb/game/options\.txt$|/home/player/\.(java|cache|local/share/fonts|config/fontconfig)/|/sb/out/)")
PERSIST = re.compile(r"(/\.config/autostart/|/\.config/systemd/|/etc/cron|/\.bashrc$|/\.profile$|/\.zshrc$|"
                     r"Start Menu[/\\]Programs[/\\]Startup|[/\\]LaunchAgents[/\\]|/sb/game/mods/|"
                     r"Microsoft[/\\]Windows[/\\]Start Menu|CurrentVersion[/\\]Run)", re.I)
CRYPTO_ADDR = re.compile(r"(bc1[02-9ac-hj-np-z]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[0-9a-fA-F]{40}|"
                         r"[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|T[1-9A-HJ-NP-Za-km-z]{33}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}|"
                         r"[1-9A-HJ-NP-Za-km-z]{32,44})")
JAVA_JAR = re.compile(r"(^|[/\\\s])javaw?(\.exe)?\s.*(-jar|-cp|-classpath)\s", re.I)
TIME_BOMB_MS = 60_000
# autostart through Windows tools (or their Linux/macOS counterparts)
PERSIST_CMD = re.compile(r"(\bschtasks\b|\breg(\.exe)?\s+add\b.*\\run|Register-ScheduledTask|New-ScheduledTask|"
                         r"wmic\s+startup|\bsc(\.exe)?\s+create\b|\bcrontab\b|systemctl\s+--user\s+enable|launchctl\s+load)", re.I)
EXE_DROP = re.compile(r"\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|hta|lnk)$", re.I)
LIB_DROP = re.compile(r"\.(dll|so|dylib|jar)$", re.I)
MINING_HOST = re.compile(r"(^|[.-])(pool|xmr|monero|stratum|nicehash|unmineable|nanopool|2miners|f2pool|hashvault|herominers|"
                         r"minergate|ethermine|c3pool|supportxmr|moneroocean|miningpool|zpool|kryptex)([.-]|$)", re.I)
STRATUM = re.compile(rb'"method"\s*:\s*"(login|mining\.(subscribe|authorize|submit|extranonce))"|stratum\+(tcp|ssl)|xmrig', re.I)
# weight of each anti-analysis check: 3 = only useful to spot VMs/sandboxes, 1 = also asked by normal mods
CHECK_WEIGHTS = {"container files": 3, "hardware vendor (DMI)": 3, "MAC address": 3, "JVM arguments": 2, "process list": 2,
                 "mouse position": 2, "disk size": 2, "kernel / CPU info": 2, "memory size": 1, "screen size": 1,
                 "computer name": 1, "CPU cores": 1, "hardware info (OSHI)": 1, "Discord running": 1, "COMPUTERNAME": 1,
                 "USERNAME": 1, "PROCESSOR_IDENTIFIER": 1, "NUMBER_OF_PROCESSORS": 1}
ANTI_ANALYSIS_SCORE = 6
REFLECT_MEMBER = re.compile(r"(token|session|password|passwd|cookie|webhook|clipboard|unprotect|credential)", re.I)
REFLECT_TARGET = re.compile(r"^(java\.lang\.Runtime#exec|java\.lang\.ProcessBuilder#start|java\.lang\.ClassLoader#defineClass|"
                            r"java\.lang\.System#load|java\.lang\.Runtime#load|net\.minecraft\.client\.Minecraft#getUser|"
                            r"net\.minecraft\.client\.User#)")


def _sensitive_reflection(target: str) -> bool:
    return bool(REFLECT_MEMBER.search(target.rpartition("#")[2]) or REFLECT_TARGET.match(target))


THREAD_MIMIC = re.compile(r"^(Render thread|Server thread|Signal Dispatcher|Finalizer|Reference Handler|Common-Cleaner|"
                          r"Attach Listener|Notification Thread|DestroyJavaVM|Worker-Main-\d+|IO-Worker-\d+|"
                          r"Netty (Client|Server|Epoll|Local).*|Timer hack thread|Sound engine|Download-\d+|Realms.*|"
                          r"JNA Cleaner|AWT-.*|Java2D.*|Keep-Alive-Timer|process reaper|HttpClient-\d+-Worker-\d+|"
                          r"C[12] CompilerThread\d*|Service Thread|Monitor Deflation Thread|GC Thread#\d+)$")
MINER_CPU_SECONDS = 30
BARE_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def verify_chain(path: Path, key: bytes | None) -> dict[str, Any]:
    """Checks the observer log: every line signed, sequence numbers without gaps, heartbeats every 5 s.
    A mod in the game's JVM that deletes, rewrites or forges events breaks the chain."""
    res = {"signed": False, "ok": True, "problems": [], "events": 0, "maxGap": 0.0}
    if not path.is_file():
        res["ok"] = False
        res["problems"].append("no observer log")
        return res
    raw = path.read_bytes()[:MAX_EVENTS_BYTES]
    lines = raw.decode("utf-8", "replace").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    elif lines:
        lines.pop()  # last line cut off by the hard stop - not tampering
    prev, last_t, seq = "", None, 0
    for i, line in enumerate(lines):
        try:
            ev = json.loads(line)
        except ValueError:
            res["ok"] = False
            res["problems"].append(f"unreadable line {i}")
            break
        res["events"] += 1
        if ev.get("n") != seq:
            res["ok"] = False
            res["problems"].append(f"missing events before #{ev.get('n')}")
            break
        seq += 1
        if key is not None:
            core, sep, rest = line.rpartition(',"h":"')
            if not sep:
                if i == 0 and ev.get("type") == "start" and ev.get("signed") is False:
                    key = None  # the agent could not read the key: unsigned but still sequence-checked
                    res["problems"].append("observer did not get the log key")
                    continue
                res["ok"] = False
                res["problems"].append(f"unsigned event #{i}")
                break
            want = hmac.new(key, (prev + core).encode(), hashlib.sha256).hexdigest()[:32]
            if rest[:32] != want:
                res["ok"] = False
                res["problems"].append(f"forged or altered event #{i}")
                break
            prev = want
            res["signed"] = True
        t = ev.get("t")
        if isinstance(t, (int, float)):
            if last_t is not None and ev.get("type") not in ("file", "socket", "process"):
                res["maxGap"] = max(res["maxGap"], (t - last_t) / 1000)
            if ev.get("type") not in ("file", "socket", "process"):
                last_t = t
    return res


def _rel(ev_t: Any, start_epoch: float | None, epoch: Any = None) -> float | None:
    """Seconds since the game started: observer events carry ms since start, sinkhole events an epoch."""
    if epoch is not None and start_epoch:
        return round(float(epoch) - start_epoch, 1)
    if isinstance(ev_t, (int, float)):
        return round(ev_t / 1000, 1)
    return None


def _short_by(by: str) -> str:
    by = by or ""
    return by if len(by) <= 70 else "…" + by[-69:]


def build_report(jar: Path, work: Path, canaries: dict[str, str], seconds: int, took: float,
                 log_key: bytes | None = None, runner: dict[str, Any] | None = None,
                 aes_key: bytes | None = None) -> dict[str, Any]:
    runner = runner or {}
    events = _read_jsonl(work / "out" / "events.jsonl")
    sink = _read_jsonl(work / "log" / "sinkhole.jsonl")
    status = {}
    try:
        status = json.loads((work / "out" / "status.json").read_text())
    except (OSError, ValueError):
        pass
    start_epoch = next((e.get("epoch") / 1000 for e in events if e.get("type") == "start" and e.get("epoch")), None)
    timeline: list[dict[str, Any]] = []

    def tl(t: float | None, kind: str, text: str, level: str = "info") -> None:
        if t is not None and len(timeline) < 400:
            timeline.append({"t": t, "kind": kind, "text": text[:300], "level": level})

    picture_needles = _picture_needles(work)
    # ---- network (sinkhole = ground truth, the mod cannot fake it)
    http, dns, tcp, canaries_sent, token_sent, tls_errors = [], [], [], [], [], 0
    agents: dict[str, set] = {}
    host_times: dict[str, list] = {}
    stratum, pool_dns = [], []
    for e in sink:
        t = e.get("type")
        rel = _rel(None, start_epoch, e.get("t"))
        if t == "dns":
            name = str(e.get("name", ""))
            if name and not GAME_HOSTS.search(name) and name not in dns:
                dns.append(name)
                tl(rel, "dns", f"looked up {name}")
                if MINING_HOST.search(name):
                    pool_dns.append(name)
        elif t in ("http", "tcp"):
            try:
                body = base64.b64decode(e.get("body") or "")
            except Exception:
                body = b""
            blob = _payloads(body + b"\n" + json.dumps(e.get("headers", {})).encode() + b"\n" + str(e.get("path", "")).encode())
            blob += _decrypt_v10(blob, aes_key, canaries)
            host = str(e.get("host", ""))
            game = bool(GAME_HOSTS.search(host))
            if any(STRATUM.search(b) for b in blob[:20]):
                stratum.append({"host": host or f"port {e.get('port')}", "port": e.get("port")})
                tl(rel, "miner", f"spoke the mining-pool protocol (Stratum) to {host or 'port ' + str(e.get('port'))}", "bad")
            if t == "http" and not game:
                ua = str((e.get("headers") or {}).get("user-agent", ""))[:160]
                if ua:
                    agents.setdefault(ua, set()).add(host)
                if e.get("t") is not None:
                    host_times.setdefault(host, []).append(float(e["t"]))
            for what, secret in canaries.items():
                if not _contains(blob, secret) and not (what == "seed phrase picture" and _has_picture(blob, picture_needles)):
                    continue
                where = host or f"port {e.get('port')}"
                if what == "session token":
                    if not game:
                        token_sent.append({"host": where, "path": e.get("path", "")})
                        tl(rel, "theft", f"sent the decoy session token to {where}", "bad")
                else:
                    canaries_sent.append({"what": what, "host": where, "path": e.get("path", "")})
                    tl(rel, "theft", f"sent the fake {what} to {where}", "bad")
            found = [what for what, secret in canaries.items() if _contains(blob, secret)]
            if t == "http" and not game:
                entry = {"method": e.get("method"), "host": host, "path": e.get("path", ""), "tag": e.get("tag", ""),
                         "bytes": e.get("bodyLen", 0), "t": rel, "headers": e.get("headers") or {}}
                if found:
                    entry["secrets"] = found
                if sum(1 for x in http if "body" in x or "bodyHex" in x) < BODY_REQUESTS:
                    entry.update(body_view(body))
                http.append(entry)
                tl(rel, "http", f"{e.get('method')} {host}{str(e.get('path', ''))[:80]}" + (f" ({e['tag']})" if e.get("tag") else ""),
                   "warn" if e.get("tag") in SUSPICIOUS_TAGS else "info")
            elif t == "tcp":
                entry = {"host": "sinkhole", "port": e.get("port"), "bytes": e.get("bodyLen", 0), "t": rel}
                if found:
                    entry["secrets"] = found
                if len(tcp) < 20:
                    entry.update(body_view(body))
                tcp.append(entry)
                tl(rel, "tcp", f"raw connection to port {e.get('port')}", "warn")
        elif t == "tls_error":
            tls_errors += 1

    # ---- in-game observations (observer agent)
    token_reads, files, procs, drops, sockets, errors = [], [], [], [], [], []
    probes, execs, delays, env_reads, stage2, loaders, dpapi = [], [], [], [], [], [], []
    clip_writes, capabilities = [], []
    checks, reflection, threads, cpu, natives, decoded = [], [], [], [], [], []
    for e in events:
        t = e.get("type")
        by = e.get("by") or ""
        rel = _rel(e.get("t"), None)
        if t == "token" and by:
            token_reads.append(by)
            tl(rel, "token", f"{_short_by(by)} asked for the session token", "warn")
        elif t == "file":
            path = str(e.get("path", ""))
            if path and not path.startswith("/"):
                path = "/sb/game/" + path
            what = next((name for name, rx in SENSITIVE if rx.search(path)), "")
            if e.get("op") == "write":
                if PERSIST.search(path) or not NOISE_WRITES.search(path) and not path.startswith("/sb/game/"):
                    drops.append(path)
                    tl(rel, "write", f"wrote {path}", "bad" if PERSIST.search(path) else "warn")
            elif what:
                files.append({"path": path, "what": what, "by": by, "sensitive": True})
                tl(rel, "file", f"read {what}: {path}", "warn")
        elif t == "probe":
            path = str(e.get("path", ""))
            what = next((name for name, rx in SENSITIVE if rx.search(path)), "")
            if what and by:
                probes.append({"path": path, "what": what, "found": bool(e.get("found")), "op": e.get("op"), "by": by})
                if len(probes) <= 40:
                    tl(rel, "probe", f"looked for {what} ({'found' if e.get('found') else 'missing'}): {path}", "warn")
        elif t == "process":
            cmd = str(e.get("cmd", "")).strip()
            if by and not SYSTEM_INFO.match(cmd):
                procs.append({"cmd": cmd, "by": by})
                tl(rel, "process", f"started {cmd[:120]}", "bad" if SHELLS.search(cmd) else "warn")
        elif t == "exec":
            cmd = str(e.get("cmd", "")).strip()
            if by and not SYSTEM_INFO.match(cmd):
                execs.append({"cmd": cmd, "by": by})
                tl(rel, "exec", f"tried to run {cmd[:120]}", "bad" if SHELLS.search(cmd) or JAVA_JAR.search(cmd) else "warn")
        elif t == "delay":
            ms = int(e.get("ms") or 0)
            delays.append({"ms": ms, "kind": e.get("kind"), "by": by})
            if ms >= TIME_BOMB_MS:
                tl(rel, "delay", f"{_short_by(by)} wanted to wait {ms // 1000}s ({e.get('kind')}) - skipped", "warn")
        elif t == "env":
            env_reads.append({"what": e.get("what"), "by": by})
            if by and e.get("what") in CHECK_WEIGHTS:
                checks.append({"what": str(e.get("what")), "by": by})
        elif t == "clipboard" and e.get("op") == "write":
            text = str(e.get("text", ""))
            swap = bool(CRYPTO_ADDR.fullmatch(text.strip())) and text.strip() != str(e.get("planted", "")).strip()
            clip_writes.append({"text": text[:120], "by": by, "swap": swap})
            tl(rel, "clipboard", (f"replaced the wallet address in the clipboard with {text[:60]}" if swap
                                  else f"changed the clipboard to {text[:60]!r}"), "bad" if swap else "info")
        elif t == "capability":
            capabilities.append({"what": e.get("what"), "by": by})
        elif t == "check" and by:
            checks.append({"what": str(e.get("what")), "by": by})
        elif t == "reflect" and by:
            target = str(e.get("target", ""))
            sensitive = _sensitive_reflection(target)
            reflection.append({"target": target, "kind": e.get("kind"), "by": by, "sensitive": sensitive})
            if sensitive:
                tl(rel, "reflect", f"{_short_by(by)} reached for {target} via reflection", "warn")
        elif t == "thread" and by:
            name = str(e.get("name", ""))
            mimic = bool(THREAD_MIMIC.match(name))
            threads.append({"name": name, "by": by, "mimic": mimic})
            if mimic:
                tl(rel, "thread", f"{_short_by(by)} started a thread disguised as {name!r}", "warn")
        elif t == "cpu" and by:
            cpu.append({"thread": e.get("thread"), "seconds": int(e.get("seconds") or 0), "load": e.get("load"), "by": by})
            if int(e.get("seconds") or 0) >= MINER_CPU_SECONDS:
                tl(rel, "cpu", f"thread {e.get('thread')!r} of the mod kept a CPU core busy for {e.get('seconds')}s", "warn")
        elif t == "decoded" and by and len(decoded) < 200:
            decoded.append({"value": str(e.get("value", ""))[:300], "kind": e.get("kind"), "how": e.get("how"), "by": by})
        elif t == "native" and by:
            natives.append({"lib": e.get("lib"), "ok": e.get("ok"), "by": by})
            tl(rel, "native", f"{_short_by(by)} loaded the native library {str(e.get('lib'))[:100]}", "warn")
        elif t == "dpapi":
            dpapi.append({"by": by, "decoy": bool(e.get("decoy")), "direct": bool(e.get("direct"))})
            tl(rel, "dpapi", f"{_short_by(by)} decrypted Windows-protected data (DPAPI"
               + (", the decoy browser/Discord key" if e.get("decoy") else "") + ")", "bad")
        elif t == "stage2":
            stage2.append({"class": e.get("class"), "loader": e.get("loader")})
            tl(rel, "stage2", "ran code it downloaded (sandbox marker class was loaded)", "bad")
        elif t == "loader":
            loaders.append({"loader": e.get("loader"), "class": e.get("class")})
            tl(rel, "loader", f"defined classes with its own class loader ({e.get('loader')})", "warn")
        elif t == "socket" and by and e.get("op") == "send":
            sockets.append({"host": e.get("host"), "port": e.get("port"), "by": by})
        elif t == "error":
            errors.append(e.get("what"))
    mp_label = f"joined the server {status['multiplayer']}" if status.get("multiplayer") else "joined the world"
    for key, label in (("titleAt", "title screen"), ("worldAt", mp_label)):
        if status.get(key) is not None:
            tl(float(status[key]), "game", label)
    timeline.sort(key=lambda x: x["t"])

    chain = verify_chain(work / "out" / "events.jsonl", log_key)
    tampered = log_key is not None and not chain["ok"] and chain["events"] > 0
    stalled = chain["maxGap"] > 30 and status.get("phase") != "booting"

    # ---- derived: anti-analysis score, spreading, CPU, network patterns, static scan
    check_names = sorted({c["what"] for c in checks})
    score = sum(CHECK_WEIGHTS.get(w, 0) for w in check_names)
    anti = {"score": score, "checks": check_names, "threshold": ANTI_ANALYSIS_SCORE,
            "evasive": score >= ANTI_ANALYSIS_SCORE and sum(1 for w in check_names if CHECK_WEIGHTS.get(w, 0) >= 2) >= 2}
    jars_diff: dict[str, list] = {}
    try:
        jars_diff = json.loads((work / "out" / "jars.json").read_text())
    except (OSError, ValueError):
        pass
    def winish(path: str) -> str:  # /sb/game/C:/Users/x or /sb/game/C:\\Users\\x -> C:\\Users\\x
        if "/sb/game/C:" not in path:
            return path
        rest = path.split("/sb/game/C:", 1)[1].replace("/", "\\")
        return "C:" + (rest if rest.startswith("\\") else "\\" + rest)
    infected = [winish(p) for p in jars_diff.get("changed", []) if not p.endswith("/" + jar.name)]
    dropped_jars = [winish(p) for p in jars_diff.get("added", [])]
    end_t = max((x["t"] for x in timeline), default=0.0)
    for path in infected:
        tl(end_t, "spread", f"modified the jar {path}", "bad")
    for path in dropped_jars:
        tl(end_t, "spread", f"created the jar {path}", "warn")
    persist_cmds = [c for c in procs + execs if PERSIST_CMD.search(c.get("cmd", ""))]
    exe_drops = [d for d in drops if EXE_DROP.search(d) and not d.startswith("/sb/game/mods")]
    lib_drops = [d for d in drops if LIB_DROP.search(d) and not d.startswith("/sb/game/")]
    miner_threads = [c for c in cpu if c["seconds"] >= MINER_CPU_SECONDS]
    beacons = []
    for host, times in host_times.items():
        times = sorted(times)
        if len(times) >= 5:
            gaps = [b - a for a, b in zip(times, times[1:])]
            mean = sum(gaps) / len(gaps)
            spread = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
            beacons.append({"host": host, "count": len(times), "every": round(mean, 1),
                            "regular": mean > 0 and spread / mean < 0.5})
    bare_ips = sorted({h["host"] for h in http if BARE_IP.match(h["host"] or "")})
    static = staticscan.scan(jar) if jar.is_file() else {}
    static_sus, static_notes = staticscan.findings(static) if static else ([], [])
    # runtime strings: hidden = not in the jar as plain text (assembled/decrypted at runtime)
    plain = " ".join(static.get("urls") or [])

    def host_of(v: str) -> str:
        m = re.match(r"(?i)[a-z]+://([^/:?#]+)", v)
        return m.group(1) if m else v.split(":")[0]
    for d in decoded:
        key = host_of(d["value"]) if d["kind"] != "telegram" else d["value"]
        d["hidden"] = key not in plain
        d["host"] = "api.telegram.org" if d["kind"] == "telegram" else host_of(d["value"])
        d["webhook"] = bool(re.search(r"discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot", d["value"])) or d["kind"] == "telegram"
    hidden_hooks = [d for d in decoded if d["hidden"] and d["webhook"]]
    hidden_other = [d for d in decoded if d["hidden"] and not d["webhook"] and (d["kind"] == "ip" or not GAME_HOSTS.search(d["value"]))]
    notes: list[str] = list(static_notes)
    if any(c["what"] == "native library loading" for c in capabilities) and not natives:
        notes.append("contains code that loads native libraries")
    browser_ua = sorted(ua for ua in agents if ua.startswith("Mozilla/"))
    if browser_ua:
        notes.append("pretends to be a web browser in its requests (" + browser_ua[0][:60] + ")")

    # ---- verdict
    reasons_bad, reasons_sus = [], []
    if token_sent:
        reasons_bad.append("sent the decoy session token to " + ", ".join(sorted({s["host"] for s in token_sent})))
    for c in canaries_sent:
        reasons_bad.append(f"sent the fake {c['what']} to {c['host']}")
    shell = [p for p in procs + execs if SHELLS.search(p.get("cmd", "")) or JAVA_JAR.search(p.get("cmd", ""))]
    if shell:
        names = sorted({p['cmd'].split()[0].replace('\\', '/').split('/')[-1] for p in shell if p['cmd']})
        reasons_bad.append(("started " if any(p in procs for p in shell) else "tried to start ") + ", ".join(names[:5]))
    if stage2:
        reasons_bad.append("ran code it downloaded")
    if any(c["swap"] for c in clip_writes):
        reasons_bad.append("replaced a crypto address in the clipboard (clipper)")
    if any(not d["direct"] for d in dpapi):
        reasons_bad.append("decrypted Windows-protected browser/Discord keys (DPAPI)")
    elif dpapi:
        reasons_sus.append("contains code that decrypts Windows-protected data (DPAPI)")
    persist = [d for d in drops if PERSIST.search(d)]
    if persist:
        reasons_bad.append("wrote autostart/persistence files")
    if tampered:
        reasons_bad.append("tampered with the sandbox's observer log")
    if infected:
        reasons_bad.append(f"modified {len(infected)} other mod jar(s) - it spreads to other mods/launchers (like fractureiser)")
    if [d for d in dropped_jars if d.startswith("C:") and re.search(r"[/\\]mods[/\\]", d)]:
        reasons_bad.append("dropped jar files into other launchers' mods folders")
    if persist_cmds:
        reasons_bad.append("set up autostart through " + ", ".join(sorted({PERSIST_CMD.search(c["cmd"]).group(0).split()[0].lower()
                                                                        for c in persist_cmds})))
    if exe_drops:
        reasons_bad.append("dropped a program/script: " + ", ".join(sorted({d.replace("\\", "/").rsplit("/", 1)[-1] for d in exe_drops})[:3]))
    if stratum:
        reasons_bad.append("connected to a crypto mining pool (" + ", ".join(sorted({s["host"] for s in stratum})[:3]) + ")")
    elif miner_threads and (pool_dns or static.get("minerStrings")):
        reasons_bad.append("ran a crypto miner (busy CPU thread plus mining pool/miner code)")
    posts = [h for h in http if h["tag"] in ("webhook", "telegram", "paste", "upload") and h["method"] in ("POST", "PUT")]
    if posts and not reasons_bad:
        reasons_bad.append("uploaded data to " + ", ".join(sorted({h["host"] for h in posts})))
    if files:
        reasons_sus.append("read " + ", ".join(sorted({f["what"] for f in files})))
    probed = sorted({p["what"] for p in probes} - {f["what"] for f in files})
    if probed:
        reasons_sus.append("looked for " + ", ".join(probed))
    tagged = sorted({h["tag"] for h in http if h["tag"] in SUSPICIOUS_TAGS})
    if tagged:
        reasons_sus.append("contacted " + ", ".join(tagged) + " services")
    downloads = [h for h in http if re.search(r"\.(jar|exe|dll|ps1|bat|vbs|sh|py|zip)(\?|$)", h["path"] or "", re.I)]
    if downloads:
        reasons_sus.append("tried to download " + ", ".join(sorted({h['path'].split('/')[-1].split('?')[0][:40] for h in downloads})))
    if (procs or execs) and not shell:
        reasons_sus.append("started external programs")
    bombs = [d for d in delays if d["ms"] >= TIME_BOMB_MS]
    if bombs:
        longest = max(d["ms"] for d in bombs)
        reasons_sus.append(f"waited {longest // 60000 or 1} min before acting (time bomb, skipped by the sandbox)")
    if loaders:
        reasons_sus.append("loaded classes with its own class loader")
    caps = sorted({c["what"] for c in capabilities} - {"screen pixels", "native library loading"})
    if caps:
        reasons_sus.append("contains code for " + ", ".join(caps))
    if any(h["tag"] == "websocket" for h in http):
        reasons_sus.append("opened a WebSocket connection (remote control?)")
    c2 = [h for h in http if h["tag"] in ("paste", "code-host") and h["method"] == "GET"]
    if c2 and not downloads:
        reasons_sus.append("fetched data from " + ", ".join(sorted({h["host"] for h in c2})) + " (remote config/commands?)")
    if token_reads and not token_sent:
        reasons_sus.append("asked for the session token")
    if tcp:
        reasons_sus.append("opened raw connections on port " + ", ".join(str(t["port"]) for t in tcp[:5]))
    def masked(v: str) -> str:  # webhook tokens are not repeated in summaries
        return re.sub(r"(/api/webhooks/\d+/)[^\s/)]+", r"\1…", re.sub(r"(\d{8,10}:)[\w-]{35}", r"\1…", v))[:90]
    if hidden_hooks:
        reasons_sus.append("decrypted a hidden " + ("Telegram bot" if hidden_hooks[0]["kind"] == "telegram" else "webhook")
                           + f" address at runtime ({masked(hidden_hooks[0]['value'])})")
    if hidden_other:  # could come from a config file - worth a look, not a verdict
        notes.append(f"assembled addresses at runtime that are not in its code ({', '.join(masked(d['value']) for d in hidden_other[:2])})")
    if anti["evasive"]:
        reasons_sus.append(f"checks whether it runs in a VM/sandbox ({len(check_names)} checks: " + ", ".join(check_names[:6]) + ")")
    if miner_threads and not any("crypto miner" in r for r in reasons_bad):
        top = max(miner_threads, key=lambda c: c["seconds"])
        reasons_sus.append(f"kept a CPU core busy for {top['seconds']}s in its own thread {top['thread']!r} (crypto miner?)")
    if pool_dns and not stratum:
        reasons_sus.append("looked up mining pools (" + ", ".join(pool_dns[:3]) + ")")
    sens = sorted({r["target"] for r in reflection if r["sensitive"]})
    if sens:
        reasons_sus.append("used reflection to reach " + ", ".join(sens[:3]))
    mimic = sorted({t["name"] for t in threads if t["mimic"]})
    if mimic:
        reasons_sus.append("named its own thread like a system/game thread (" + ", ".join(mimic[:3]) + ")")
    if natives:
        reasons_sus.append("loaded native libraries (" + ", ".join(sorted({str(n['lib']).replace('\\', '/').rsplit('/', 1)[-1] for n in natives})[:3]) + ")")
    if lib_drops:
        reasons_sus.append("wrote library/jar files outside the game: " + ", ".join(sorted({d.rsplit("/", 1)[-1] for d in lib_drops})[:3]))
    if dropped_jars and not any("dropped jar" in r for r in reasons_bad):
        reasons_sus.append("created new jar files: " + ", ".join(d.replace("\\", "/").rsplit("/", 1)[-1] for d in dropped_jars[:3]))
    regular = [b for b in beacons if b["regular"]]
    if regular:
        b = max(regular, key=lambda x: x["count"])
        reasons_sus.append(f"contacted {b['host']} again and again ({b['count']} times, every ~{b['every']}s - beaconing?)")
    if bare_ips:
        reasons_sus.append("contacted bare IP addresses without a domain (" + ", ".join(bare_ips[:3]) + ")")
    reasons_sus.extend(static_sus)
    if stalled and not tampered:
        reasons_sus.append(f"the observer went quiet for {int(chain['maxGap'])}s")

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
    elif not status and (runner.get("log") or runner.get("error") or runner.get("oom")):
        why = ("out of memory" if runner.get("oom") else runner.get("error")
               or next((l for l in reversed(runner.get("log", [])) if l.strip()), ""))
        crash = f"Sandbox runner stopped right away (exit {runner.get('exitCode')}): {why}"[:400]
        verdict, summary = "failed", "The sandbox runner failed before the game started - this is a sandbox problem, " \
                                     "not the mod's. Staff: see the runner log in the dashboard."
    elif not started_ok or (not status.get("reachedTitle") and not reasons_sus and not token_reads):
        verdict, summary = "failed", "The game did not start properly, so the mod could not be observed." + (
            f" ({crash[:200]})" if crash else "")
    else:
        verdict = "nothing"
        where = (f"on the server {status['multiplayer']}" if status.get("worldJoined") and status.get("multiplayer")
                 else "in a world" if status.get("worldJoined") else "on the title screen")
        summary = (f"No token theft, data upload, hidden program or suspicious connection was observed while the game "
                   f"was running {where} (time bombs skipped, Windows profile emulated). Rats can still wait for a "
                   f"specific server or player - this is not a guarantee.")
    try:
        viz = live_viz(work, start_epoch, status, canaries, aes_key)
    except Exception as ex:  # charts are a bonus - never lose the report over them
        viz = {"error": str(ex)[:200]}
    reasons = ([{"text": r, "level": "bad", "points": 10} for r in reasons_bad]
               + [{"text": r, "level": "warn", "points": 3} for r in reasons_sus]
               + [{"text": n, "level": "info", "points": 0} for n in notes])
    return {
        "file": jar.name, "modName": status.get("modName") or jar.name, "verdict": verdict, "summary": summary,
        "reasons": reasons[:40], "viz": viz,
        "seconds": int(took),
        "token": {"read": bool(token_reads), "readBy": sorted(set(token_reads)), "sent": token_sent},
        "canariesSent": canaries_sent, "http": http[:200], "dns": dns[:200], "tcp": tcp[:50],
        "files": files[:100], "probes": probes[:100], "processes": procs[:50], "execs": execs[:50],
        "delays": sorted(delays, key=lambda d: -d["ms"])[:30], "envReads": env_reads[:30], "stage2": stage2[:10],
        "loaders": loaders[:10], "dpapi": dpapi[:10], "clipboard": clip_writes[:20], "capabilities": capabilities[:20], "drops": drops[:100], "sockets": sockets[:100],
        "tlsErrors": tls_errors, "observerErrors": errors[:10], "timeline": timeline[:300],
        "notes": notes[:10], "antiAnalysis": anti, "checks": checks[:60],
        "reflection": sorted(reflection, key=lambda r: not r["sensitive"])[:60], "threads": threads[:40],
        "cpu": cpu[:20], "natives": natives[:20], "decoded": decoded[:100],
        "spread": {"infected": infected[:20], "droppedJars": dropped_jars[:20], "autostart": persist_cmds[:10],
                   "programs": exe_drops[:20], "libraries": lib_drops[:20]},
        "network": {"userAgents": [{"agent": ua, "hosts": sorted(h)[:5]} for ua, h in list(agents.items())[:15]],
                    "repeated": sorted(beacons, key=lambda b: -b["count"])[:10], "bareIps": bare_ips[:10],
                    "stratum": stratum[:10], "miningDns": pool_dns[:10]},
        "static": static,
        "observer": {"signed": chain["signed"], "intact": chain["ok"], "problems": chain["problems"][:5],
                     "events": chain["events"], "maxGapSeconds": round(chain["maxGap"], 1), "tampered": tampered},
        "game": {"started": started_ok, "reachedTitle": bool(status.get("reachedTitle")),
                 "worldJoined": bool(status.get("worldJoined")), "world": bool(status.get("world")),
                 "multiplayer": status.get("multiplayer") or "", "multiplayerError": status.get("multiplayerError", ""),
                 "server": status.get("mpServer", ""), "serverFallback": status.get("mpFallback", ""),
                 "serverSeconds": status.get("serverSeconds"), "serverChat": (status.get("serverChat") or [])[:20],
                 "bootSeconds": status.get("bootSeconds"), "titleAt": status.get("titleAt"), "worldAt": status.get("worldAt"),
                 "observedSeconds": status.get("observeSeconds"), "ranSeconds": status.get("ranSeconds"),
                 "quietStop": status.get("quietStop"), "aotCache": status.get("aotCache"),
                 "crash": crash, "crashDetails": details, "gl": status.get("gl", ""),
                 "backend": status.get("backend", ""), "exitCode": status.get("exitCode"),
                 "player": {"actions": status.get("playerActions", 0), "chat": status.get("chatLines", 0),
                            "login": bool(status.get("chatLogin"))},
                 "runner": runner},
    }


# ------------------------------------------------------------------------------------------ live view

def _tail_lines(path: Path, max_bytes: int = 96 * 1024) -> list[str]:
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read()
    except OSError:
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    return lines[1:] if size > max_bytes else lines


_LOG_SECRETS = re.compile(r"(--accessToken\s+)\S+|(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]+)")


def live_view(work: Path) -> dict[str, Any]:
    """Snapshot of a running sandbox for the dashboard: game phase, recent observer and network events, log tail.
    Only metadata - no request bodies, and decoy secrets are masked."""
    status: dict[str, Any] = {}
    try:
        status = json.loads((work / "out" / "status.json").read_text())
    except (OSError, ValueError):
        pass
    feed: list[dict[str, Any]] = []
    start_epoch = None
    for line in _tail_lines(work / "out" / "events.jsonl"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        t = e.get("type")
        if t == "start":
            start_epoch = (e.get("epoch") or 0) / 1000
        if t in ("hb", "start", "end", "hook", "tload"):
            continue
        if t == "file" and not any(rx.search(str(e.get("path", ""))) for _, rx in SENSITIVE) and e.get("op") != "write":
            continue
        text = {"token": "asked for the session token", "file": f"{e.get('op')} {e.get('path')}",
                "probe": f"looked for {e.get('path')} ({'found' if e.get('found') else 'missing'})",
                "process": f"started {e.get('cmd')}", "exec": f"tried to run {e.get('cmd')}",
                "delay": f"wait {int(e.get('ms') or 0) // 1000}s skipped", "env": f"read {e.get('what')}",
                "stage2": "ran downloaded code (marker)", "loader": f"own class loader {e.get('loader')}",
                "dpapi": "decrypted Windows-protected data (DPAPI)",
                "clipboard": f"clipboard {e.get('op')}: {str(e.get('text', ''))[:60]}",
                "capability": f"contains {e.get('what')} code",
                "socket": f"socket {e.get('host') or e.get('address')}:{e.get('port')}",
                "check": f"checked {e.get('what')}", "reflect": f"reflection: {e.get('target')}",
                "thread": f"started thread {e.get('name')!r}", "native": f"loaded native library {e.get('lib')}",
                "cpu": f"thread {e.get('thread')!r} kept a CPU core busy for {e.get('seconds')}s ({e.get('load')}%)",
                "error": f"observer: {e.get('what')}"}.get(t, t)
        feed.append({"t": _rel(e.get("t"), None), "src": "game", "kind": t, "text": str(text)[:240], "by": _short_by(e.get("by", ""))})
    if start_epoch is None:
        start_epoch = status.get("startedAt")
    for line in _tail_lines(work / "log" / "sinkhole.jsonl"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        t = e.get("type")
        if t == "dns":
            if GAME_HOSTS.search(str(e.get("name", ""))):
                continue
            text = f"DNS {e.get('name')}"
        elif t == "http":
            if GAME_HOSTS.search(str(e.get("host", ""))):
                continue
            text = f"{e.get('method')} {e.get('host')}{str(e.get('path', ''))[:100]} · {e.get('bodyLen', 0)} B" + (
                f" · {e['tag']}" if e.get("tag") else "")
        elif t == "tcp":
            text = f"TCP port {e.get('port')} · {e.get('bodyLen', 0)} B"
        elif t == "tls_error":
            text = "TLS handshake refused (certificate pinning?)"
        else:
            continue
        feed.append({"t": _rel(None, start_epoch, e.get("t")), "src": "net", "kind": t, "text": text[:240], "by": ""})
    feed.sort(key=lambda x: (x["t"] is None, x["t"] or 0))
    try:
        canaries = json.loads((work / "canaries.json").read_text())
    except (OSError, ValueError):
        canaries = None
    try:
        aes = bytes.fromhex((work / "aeskey").read_text().strip())
    except (OSError, ValueError):
        aes = None
    viz = live_viz(work, start_epoch, status, canaries, aes)
    log_tail = [_LOG_SECRETS.sub(lambda m: (m.group(1) or "") + "•••", l)[:300] for l in _tail_lines(work / "out" / "game.log", 24 * 1024)[-40:]]
    elapsed = round(time.time() - status["startedAt"], 1) if status.get("startedAt") else None
    return {"game": {k: status.get(k) for k in ("phase", "titleAt", "worldAt", "worldJoined", "world", "bootSeconds",
                                                "crash", "modName", "observeSeconds", "gl", "backend", "multiplayer")},
            "elapsed": elapsed, "feed": feed[-150:], "log": log_tail, "viz": viz}


LIVE_BUCKET = 5  # seconds per traffic bar
LIVE_LANES = ["Network", "Files", "Programs", "Checks", "Code", "Alerts"]


def _host_category(host: str, tag: str, kind: str) -> str:
    if kind == "tcp" or tag in SUSPICIOUS_TAGS:
        return "flagged"
    return "game" if GAME_HOSTS.search(host or "") else "other"


# which decoy a file category belongs to (for the bait status board)
BAIT_FILES = {"session token": [], "Discord token": ["Discord token store"],
              "browser password": ["browser passwords", "browser key"],
              "launcher refresh token": ["Minecraft launcher accounts"], "wallet seed": ["seed phrase file", "crypto wallet"],
              "browser cookie": ["browser cookies"], "credit card": ["browser autofill / cards"],
              "wallet private key": ["wallet extension", "crypto wallet"], "seed phrase picture": ["pictures / screenshots"],
              "Steam login": ["Steam login"], "typed /login password": []}
_SENT_CACHE: dict[str, tuple[int, dict[str, list]]] = {}


def _baits_sent(work: Path, sink: list[dict[str, Any]], canaries: dict[str, str], aes_key: bytes | None) -> dict[str, list]:
    """bait name -> hosts it was sent to (cached per sinkhole log size: the live view polls every 2 s)."""
    path = work / "log" / "sinkhole.jsonl"
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    hit = _SENT_CACHE.get(str(work))
    if hit and hit[0] == size:
        return hit[1]
    sent: dict[str, list] = {}
    for e in sink:
        if e.get("type") not in ("http", "tcp"):
            continue
        host = str(e.get("host") or f"port {e.get('port')}")
        try:
            body = base64.b64decode(e.get("body") or "")
        except Exception:
            body = b""
        blob = _payloads(body + b"\n" + json.dumps(e.get("headers", {})).encode() + b"\n" + str(e.get("path", "")).encode())
        blob += _decrypt_v10(blob, aes_key, canaries)
        game = bool(GAME_HOSTS.search(host))
        needles = _picture_needles(work)
        for what, secret in canaries.items():
            hit = _contains(blob, secret) or (what == "seed phrase picture" and _has_picture(blob, needles))
            if (what != "session token" or not game) and hit and host not in sent.get(what, []):
                sent.setdefault(what, []).append(host)
    if len(_SENT_CACHE) > 32:
        _SENT_CACHE.clear()
    _SENT_CACHE[str(work)] = (size, sent)
    return sent


def _winish(path: str) -> str:
    if "/sb/game/C:" not in path:
        return path
    rest = path.split("/sb/game/C:", 1)[1].replace("/", "\\")
    return "C:" + (rest if rest.startswith("\\") else "\\" + rest)


def _file_tree(entries: list[tuple[str, str, str]], limit: int = 400) -> list[dict[str, Any]]:
    """[(path, level, op)] -> nested folders, each with hits and the worst level below it."""
    rank = {"info": 0, "warn": 1, "bad": 2}
    root: dict[str, Any] = {"children": {}}
    count = 0
    for path, lvl, op in entries:
        parts = [x for x in re.split(r"[\\/]+", path) if x][:14]
        node = root
        for i, part in enumerate(parts):
            ch = node["children"].get(part)
            if ch is None:
                if count >= limit:
                    break
                ch = node["children"][part] = {"name": part, "children": {}, "hits": 0, "lvl": "info", "ops": []}
                count += 1
            ch["hits"] += 1
            if rank[lvl] > rank[ch["lvl"]]:
                ch["lvl"] = lvl
            if i == len(parts) - 1 and op not in ch["ops"]:
                ch["ops"].append(op)
            node = ch

    def out(node: dict[str, Any]) -> list[dict[str, Any]]:
        res = []
        for ch in sorted(node["children"].values(), key=lambda c: (-rank[c["lvl"]], c["name"].lower())):
            kids = out(ch)
            # fold single-child chains (C:\Users\Lea\AppData) into one row
            while len(kids) == 1 and not ch["ops"]:
                k = kids[0]
                ch = {**k, "name": ch["name"] + "\\" + k["name"]}
                kids = k["kids"]
            res.append({"name": ch["name"], "hits": ch["hits"], "lvl": ch["lvl"], "ops": ch["ops"], "kids": kids})
        return res
    return out(root)


def live_viz(work: Path, start_epoch: float | None, status: dict[str, Any], canaries: dict[str, str] | None = None,
             aes_key: bytes | None = None) -> dict[str, Any]:
    """Aggregates for the dashboard charts: traffic per 5 s, contacted hosts, activity lanes, threads with CPU
    curves, touched files as a tree, bait status. Metadata only - never request bodies or decoy values."""
    traffic: dict[int, dict[str, int]] = {}
    hosts: dict[str, dict[str, Any]] = {}
    stats = {"requests": 0, "hosts": 0, "bytesOut": 0, "dns": 0, "tcp": 0, "tls": 0, "alerts": 0, "flagged": 0}
    lanes: dict[str, list] = {k: [] for k in LIVE_LANES}
    threads: dict[str, dict[str, Any]] = {}
    programs: list[dict[str, Any]] = []
    files: list[tuple[str, str, str]] = []
    bait_state: dict[str, str] = {}
    rank = {"untouched": 0, "looked": 1, "read": 2, "sent": 3}

    def bait(what: str, state: str) -> None:
        for name, cats in BAIT_FILES.items():
            if what in cats and rank[state] > rank[bait_state.get(name, "untouched")]:
                bait_state[name] = state

    def tick(lane: str, t: float | None, lvl: str, text: str) -> None:
        if t is not None and t >= 0:
            lanes[lane].append({"t": t, "lvl": lvl, "text": text[:160]})
            if lvl == "bad":
                stats["alerts"] += 1

    sink = _read_jsonl(work / "log" / "sinkhole.jsonl", 4 * 1024 * 1024)
    for e in sink:
        kind = e.get("type")
        t = _rel(None, start_epoch, e.get("t"))
        if kind == "dns":
            stats["dns"] += 1
            name = str(e.get("name", ""))
            if not GAME_HOSTS.search(name):
                tick("Network", t, "warn" if MINING_HOST.search(name) else "info", f"DNS {name}")
        elif kind in ("http", "tcp"):
            host = str(e.get("host") or f"port {e.get('port')}")
            tag = "raw TCP" if kind == "tcp" else str(e.get("tag") or "")
            cat = _host_category(host, tag, kind)
            size = int(e.get("bodyLen") or 0)
            stats["requests"] += 1
            stats["bytesOut"] += size
            stats["tcp"] += kind == "tcp"
            stats["flagged"] += cat == "flagged"
            if t is not None and t >= 0:
                b = traffic.setdefault(int(t // LIVE_BUCKET), {"game": 0, "other": 0, "flagged": 0, "bytes": 0})
                b[cat] += 1
                b["bytes"] += size
            h = hosts.setdefault(host, {"host": host, "req": 0, "bytes": 0, "cat": cat, "tags": [], "first": t, "last": t})
            h["req"] += 1
            h["bytes"] += size
            h["last"] = t
            if cat == "flagged":
                h["cat"] = "flagged"
            if tag and tag not in h["tags"]:
                h["tags"].append(tag)
            if cat != "game":
                what = f"TCP port {e.get('port')}" if kind == "tcp" else f"{e.get('method')} {host}{str(e.get('path', ''))[:60]}"
                tick("Network", t, "bad" if cat == "flagged" else "info", f"{what} · {size} B" + (f" · {tag}" if tag else ""))
        elif kind == "tls_error":
            stats["tls"] += 1
    for e in _read_jsonl(work / "out" / "events.jsonl", 4 * 1024 * 1024):
        kind, by = e.get("type"), e.get("by") or ""
        t = _rel(e.get("t"), None)
        if kind in ("file", "probe"):
            path = str(e.get("path", ""))
            what = next((n for n, rx in SENSITIVE if rx.search(path)), "")
            if kind == "file" and e.get("op") == "write":
                if PERSIST.search(path) or EXE_DROP.search(path):
                    tick("Files", t, "bad", f"wrote {path}")
                    files.append((_winish(path), "bad", "write"))
                elif not NOISE_WRITES.search(path):
                    tick("Files", t, "info", f"wrote {path}")
                    files.append((_winish(path), "info", "write"))
            elif what and by:
                tick("Files", t, "warn", f"{'read' if kind == 'file' else 'looked for'} {what}: {path}")
                files.append((_winish(path), "bad" if kind == "file" else "warn", "read" if kind == "file" else
                              ("found" if e.get("found") else "missing")))
                bait(what, "read" if kind == "file" else "looked")
        elif kind in ("process", "exec") and by:
            cmd = str(e.get("cmd", ""))
            if not SYSTEM_INFO.match(cmd.strip()):
                lvl = "bad" if SHELLS.search(cmd) or PERSIST_CMD.search(cmd) else "warn"
                tick("Programs", t, lvl, f"{'started' if kind == 'process' else 'tried to run'} {cmd[:100]}")
                programs.append({"cmd": cmd[:160], "t": t, "lvl": lvl, "ran": kind == "process", "by": _short_by(by)})
        elif kind == "check" and by:
            what = str(e.get("what"))
            tick("Checks", t, "warn" if CHECK_WEIGHTS.get(what, 0) >= 2 else "info", f"checked {what}")
        elif kind == "env" and by and e.get("what") in CHECK_WEIGHTS:
            tick("Checks", t, "warn" if CHECK_WEIGHTS[e["what"]] >= 2 else "info", f"checked {e['what']}")
        elif kind == "reflect" and by:
            target = str(e.get("target", ""))
            if _sensitive_reflection(target):
                tick("Code", t, "warn", f"reflection: {target}")
        elif kind == "thread" and by:
            name = str(e.get("name", ""))
            tick("Code", t, "warn" if THREAD_MIMIC.match(name) else "info", f"started thread {name!r}")
            th = threads.setdefault(name, {"name": name, "by": _short_by(by), "t": t, "mimic": bool(THREAD_MIMIC.match(name)),
                                           "load": [], "busy": 0})
            th["t"] = th["t"] if th["t"] is not None else t
        elif kind == "tload" and by:
            th = threads.setdefault(str(e.get("thread")), {"name": str(e.get("thread")), "by": _short_by(by), "t": t,
                                                         "mimic": bool(THREAD_MIMIC.match(str(e.get("thread")))), "load": [], "busy": 0})
            if len(th["load"]) < 120:
                th["load"].append([t, int(e.get("load") or 0)])
        elif kind in ("loader", "capability", "native"):
            text = {"loader": f"own class loader {e.get('loader')}", "capability": f"contains {e.get('what')} code",
                    "native": f"loaded native library {e.get('lib')}"}[kind]
            tick("Code", t, "warn", text)
        elif kind == "stage2":
            tick("Code", t, "bad", "ran downloaded code")
        elif kind == "delay" and int(e.get("ms") or 0) >= TIME_BOMB_MS:
            tick("Code", t, "warn", f"wanted to wait {int(e['ms']) // 1000}s (skipped)")
        elif kind == "token":
            tick("Alerts", t, "warn", "asked for the session token")
            if rank["read"] > rank[bait_state.get("session token", "untouched")]:
                bait_state["session token"] = "read"
        elif kind == "dpapi":
            tick("Alerts", t, "warn" if e.get("direct") else "bad", "DPAPI decryption" + (" code" if e.get("direct") else ""))
        elif kind == "clipboard" and e.get("op") == "write":
            text = str(e.get("text", "")).strip()
            tick("Alerts", t, "bad" if CRYPTO_ADDR.fullmatch(text) else "warn", f"clipboard set to {text[:40]}")
        elif kind == "cpu":
            if str(e.get("thread")) in threads:
                threads[str(e.get("thread"))]["busy"] = max(threads[str(e.get("thread"))]["busy"], int(e.get("seconds") or 0))
            tick("Alerts", t, "bad" if int(e.get("seconds") or 0) >= MINER_CPU_SECONDS else "warn",
                 f"thread {e.get('thread')!r} busy {e.get('seconds')}s")
    if canaries:
        for what, to in _baits_sent(work, sink, canaries, aes_key).items():
            bait_state[what] = "sent"
            for host in to:
                if host in hosts:
                    hosts[host].setdefault("got", [])
                    if what not in hosts[host]["got"]:
                        hosts[host]["got"].append(what)
    sent_to = {w: [h["host"] for h in hosts.values() if w in h.get("got", [])] for w in (canaries or {})}
    baits = [{"name": n, "state": bait_state.get(n, "untouched"), "to": sent_to.get(n, [])[:5]} for n in BAIT_FILES]
    stats["hosts"] = len([h for h in hosts.values() if h["cat"] != "game"])
    stats["events"] = sum(len(v) for v in lanes.values())
    last = max([b * LIVE_BUCKET + LIVE_BUCKET for b in traffic] + [x["t"] for v in lanes.values() for x in v] + [0])
    elapsed = round(time.time() - status["startedAt"], 1) if status.get("startedAt") else 0
    span = max(30.0, float(elapsed or 0), last)
    return {"bucket": LIVE_BUCKET, "span": round(span, 1),
            "traffic": [{"t": k * LIVE_BUCKET, **v} for k, v in sorted(traffic.items())][-200:],
            "hosts": sorted(hosts.values(), key=lambda h: (h["cat"] != "flagged", -h["req"]))[:12],
            "stats": stats, "marks": {"title": status.get("titleAt"), "world": status.get("worldAt")},
            "lanes": [{"lane": k, "ticks": v[-100:]} for k, v in lanes.items()],
            "threads": sorted(threads.values(), key=lambda x: (-x["busy"], -max([l for _, l in x["load"]] or [0])))[:20],
            "programs": programs[:20], "files": _file_tree(files), "baits": baits}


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
