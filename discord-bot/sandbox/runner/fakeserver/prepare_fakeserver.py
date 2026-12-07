"""Image build step (own build stage): the Minestom fake server and ViaProxy for the fake multiplayer join.

* Minestom: the newest release built for the image's Minecraft version (``<date>-<mc>``). If none exists yet, the
  newest release for any version - ViaProxy then translates between the game and the server.
* ViaProxy (ViaVersion + ViaBackwards + ViaRewind as one standalone proxy): a pinned release from GitHub, checked
  against the SHA-256 that GitHub publishes for the release file. Only started when the versions differ.

Never fails the build: whatever is missing, the runner falls back to the vanilla server (or singleplayer).

    python3 prepare_fakeserver.py --mc 26.3 --out /opt/fakeserver [--minestom auto] [--viaproxy 3.4.14]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
METADATA = "https://repo.maven.apache.org/maven2/net/minestom/minestom/maven-metadata.xml"
VIAPROXY_RELEASE = "https://api.github.com/repos/ViaVersion/ViaProxy/releases/tags/v{v}"
UA = {"User-Agent": "antirat-sandbox-builder (github.com/DebugSticq/AntiRat)"}


def get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def mc_of(version: str) -> str:
    """'2026.12.07a-26.3' -> '26.3'"""
    return version.split("-", 1)[1] if "-" in version else ""


def pick_minestom(versions: list[str], mc: str) -> str:
    """Newest release for exactly this Minecraft version, else the newest release (sorted by release date)."""
    releases = sorted((v for v in versions if re.fullmatch(r"\d{4}\.\d{2}\.\d{2}[a-z]?-[\w.]+", v)),
                      key=lambda v: v.split("-", 1)[0])
    exact = [v for v in releases if mc_of(v) == mc]
    if exact:
        return exact[-1]
    if not releases:
        raise RuntimeError("no Minestom release found")
    return releases[-1]


def minestom_versions() -> list[str]:
    root = ET.fromstring(get(METADATA))
    return [v.text or "" for v in root.iter("version")]


def build_minestom(version: str, out: Path) -> None:
    work = Path("/tmp/fakeserver-build")
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(HERE, work, ignore=shutil.ignore_patterns("__pycache__", "target"))
    subprocess.run(["mvn", "-B", "-q", f"-Dminestom.version={version}", "package", "dependency:copy-dependencies"],
                   cwd=work, check=True, timeout=1200)
    (out / "lib").mkdir(parents=True, exist_ok=True)
    shutil.copy2(work / "target" / "fakeserver.jar", out / "fakeserver.jar")
    for jar in (work / "target" / "lib").glob("*.jar"):
        shutil.copy2(jar, out / "lib" / jar.name)


def fetch_viaproxy(version: str, out: Path) -> str:
    release = json.loads(get(VIAPROXY_RELEASE.format(v=version)))
    name = f"ViaProxy-{version}.jar"
    asset = next((a for a in release.get("assets", []) if a.get("name") == name), None)
    if asset is None:
        raise RuntimeError(f"{name} not in the release")
    digest = str(asset.get("digest") or "")
    if not digest.startswith("sha256:"):
        raise RuntimeError("GitHub publishes no SHA-256 for " + name)
    data = get(asset["browser_download_url"])
    if hashlib.sha256(data).hexdigest() != digest.split(":", 1)[1].lower():
        raise RuntimeError("SHA-256 mismatch for " + name)
    (out / "viaproxy.jar").write_bytes(data)
    return version


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mc", default="26.3")
    ap.add_argument("--out", type=Path, default=Path("/opt/fakeserver"))
    ap.add_argument("--minestom", default="auto", help="Minestom version, or auto")
    ap.add_argument("--viaproxy", default="3.4.14", help="ViaProxy release, or none")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    info: dict = {"clientMc": a.mc, "minestom": "", "serverMc": "", "viaproxy": "", "errors": []}
    try:
        version = a.minestom if a.minestom != "auto" else pick_minestom(minestom_versions(), a.mc)
        build_minestom(version, a.out)
        info.update(minestom=version, serverMc=mc_of(version))
    except Exception as ex:  # noqa: BLE001 - optional, the runner falls back to vanilla
        info["errors"].append(f"minestom: {ex}"[:300])
    if a.viaproxy and a.viaproxy != "none" and info["minestom"]:
        try:
            info["viaproxy"] = fetch_viaproxy(a.viaproxy, a.out)
        except Exception as ex:  # noqa: BLE001 - only needed when the versions differ
            info["errors"].append(f"viaproxy: {ex}"[:300])
    (a.out / "info.json").write_text(json.dumps(info, indent=2))
    for p in [a.out, *a.out.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    print("Fake server:", json.dumps(info), file=sys.stderr if info["errors"] else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
