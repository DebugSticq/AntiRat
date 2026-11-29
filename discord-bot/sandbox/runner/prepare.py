"""Image build step: downloads Minecraft, Fabric Loader and Fabric API from the official servers.

Every file is verified against the hash published by Mojang / Fabric / Modrinth. Runs only while the Docker
image is built (with internet); the finished sandbox has no network at all.

    python3 prepare.py --mc 26.3 --out /opt/mc [--no-assets]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import urllib.parse
import urllib.request
from pathlib import Path

MANIFEST = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json"
FABRIC_META = "https://meta.fabricmc.net/v2"
MODRINTH = "https://api.modrinth.com/v2"
UA = {"User-Agent": "antirat-sandbox-builder (github.com/DebugSticq/AntiRat)"}


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def get_json(url: str):
    return json.loads(get(url))


def download(url: str, dest: Path, sha1: str | None = None, sha512: str | None = None) -> None:
    if dest.is_file():
        data = dest.read_bytes()
        if (not sha1 or hashlib.sha1(data).hexdigest() == sha1) and (not sha512 or hashlib.sha512(data).hexdigest() == sha512):
            return
    data = get(url)
    if sha1 and hashlib.sha1(data).hexdigest() != sha1:
        raise SystemExit(f"SHA-1 mismatch for {url}")
    if sha512 and hashlib.sha512(data).hexdigest() != sha512:
        raise SystemExit(f"SHA-512 mismatch for {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)


def rules_allow(rules: list | None) -> bool:
    if not rules:
        return True
    allowed = False
    arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "x86_64"
    for r in rules:
        os_rule = r.get("os", {})
        if "features" in r:
            continue
        match = True
        if os_rule.get("name") and os_rule["name"] != "linux":
            match = False
        if os_rule.get("arch") and os_rule["arch"] != arch:
            match = False
        if match:
            allowed = r.get("action") == "allow"
    return allowed


def maven_path(coord: str) -> str:
    parts = coord.split(":")
    group, artifact, version = parts[0], parts[1], parts[2]
    classifier = f"-{parts[3]}" if len(parts) > 3 else ""
    return f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}{classifier}.jar"


def make_world(version: dict, out: Path) -> None:
    """Runs the vanilla dedicated server once to generate a tiny flat world, copied to out/world-template.
    Flat + small view distance keeps loading fast with software rendering."""
    import shutil
    import subprocess
    import tempfile
    import time
    server = version["downloads"].get("server")
    if not server:
        raise RuntimeError("no server jar for this version")
    work = Path(tempfile.mkdtemp(prefix="sb-world-"))
    download(server["url"], work / "server.jar", sha1=server["sha1"])
    (work / "eula.txt").write_text("eula=true\n")
    (work / "server.properties").write_text("\n".join([
        "level-name=world", "level-type=minecraft\\:flat", "gamemode=creative", "difficulty=peaceful",
        "online-mode=false", "spawn-protection=0", "view-distance=3", "simulation-distance=3", "spawn-monsters=false",
        "generate-structures=false", "max-tick-time=-1", "server-port=25599", "motd=sandbox"]) + "\n")
    proc = subprocess.Popen(["java", "-Xmx1g", "-jar", "server.jar", "--nogui"], cwd=work, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    deadline, done = time.time() + 900, False
    assert proc.stdout and proc.stdin
    for line in proc.stdout:
        if "Done (" in line and not done:
            done = True
            proc.stdin.write("gamerule doDaylightCycle false\nsave-all flush\nstop\n")
            proc.stdin.flush()
        if time.time() > deadline:
            proc.kill()
            break
    proc.wait(timeout=120)
    if not done or not (work / "world" / "level.dat").is_file():
        raise RuntimeError("server did not finish generating the world")
    target = out / "world-template"
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(work / "world", target, ignore=shutil.ignore_patterns("session.lock"))
    # Minecraft saves level.dat via temp files (mode 600, owner root): make it readable for the sandbox user
    for p in [target, *target.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    shutil.rmtree(work, ignore_errors=True)
    print("World template created")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mc", default="26.3")
    ap.add_argument("--out", type=Path, default=Path("/opt/mc"))
    ap.add_argument("--no-assets", action="store_true", help="skip the asset objects (Minecraft 26.x does not start without them)")
    a = ap.parse_args()
    out: Path = a.out
    libs = out / "libraries"
    arch_native = "natives-linux-arm64" if platform.machine() in ("aarch64", "arm64") else "natives-linux"

    # ---- vanilla
    manifest = get_json(MANIFEST)
    entry = next((v for v in manifest["versions"] if v["id"] == a.mc), None)
    if entry is None:
        raise SystemExit(f"Minecraft {a.mc} not found in the version manifest")
    version = get_json(entry["url"])
    client = version["downloads"]["client"]
    download(client["url"], out / "client.jar", sha1=client["sha1"])
    classpath: list[str] = []
    for lib in version["libraries"]:
        if not rules_allow(lib.get("rules")):
            continue
        name = lib.get("name", "")
        if "natives-" in name and not name.endswith(":" + arch_native):
            continue
        art = lib.get("downloads", {}).get("artifact")
        if art:
            dest = libs / art["path"]
            download(art["url"], dest, sha1=art.get("sha1"))
            classpath.append(str(dest))
    idx = version["assetIndex"]
    index_path = out / "assets" / "indexes" / f"{idx['id']}.json"
    download(idx["url"], index_path, sha1=idx["sha1"])
    if not a.no_assets:
        from concurrent.futures import ThreadPoolExecutor
        objects = list({o["hash"] for o in json.loads(index_path.read_text())["objects"].values()})

        def fetch(h: str) -> None:
            download(f"https://resources.download.minecraft.net/{h[:2]}/{h}", out / "assets" / "objects" / h[:2] / h,
                     sha1=h)
        with ThreadPoolExecutor(16) as pool:
            for i, _ in enumerate(pool.map(fetch, objects)):
                if i % 1000 == 0:
                    print(f"assets {i}/{len(objects)}", flush=True)
        print(f"assets {len(objects)}/{len(objects)}", flush=True)

    # ---- Fabric Loader
    loaders = get_json(f"{FABRIC_META}/versions/loader/{urllib.parse.quote(a.mc)}")
    if not loaders:
        raise SystemExit(f"No Fabric Loader for Minecraft {a.mc}")
    loader = next((l for l in loaders if l["loader"].get("stable")), loaders[0])["loader"]["version"]
    profile = get_json(f"{FABRIC_META}/versions/loader/{urllib.parse.quote(a.mc)}/{loader}/profile/json")
    fabric_cp: list[str] = []
    for lib in profile["libraries"]:
        rel = maven_path(lib["name"])
        base = lib.get("url", "https://maven.fabricmc.net/").rstrip("/") + "/"
        dest = libs / rel
        download(base + rel, dest, sha1=lib.get("sha1"))
        # Fabric's newer ASM etc. must win over vanilla duplicates
        artifact = lib["name"].split(":")[1]
        classpath = [p for p in classpath if f"/{artifact}/" not in p.replace(str(libs), "")]
        fabric_cp.append(str(dest))

    # ---- Fabric API (most mods need it)
    extra = out / "extra-mods"
    extra.mkdir(parents=True, exist_ok=True)
    try:
        q = urllib.parse.urlencode({"loaders": json.dumps(["fabric"]), "game_versions": json.dumps([a.mc])})
        versions = get_json(f"{MODRINTH}/project/fabric-api/version?{q}")
        if versions:
            f = next((x for x in versions[0]["files"] if x.get("primary")), versions[0]["files"][0])
            download(f["url"], extra / "fabric-api.jar", sha512=f["hashes"]["sha512"])
            print("Fabric API", versions[0]["version_number"])
    except Exception as ex:  # optional
        print("Fabric API not downloaded:", ex, file=sys.stderr)

    # ---- singleplayer world for the quick-play join (generated by the official server jar)
    try:
        make_world(version, out)
    except Exception as ex:  # optional: without it the sandbox observes the title screen only
        print("World template not created:", ex, file=sys.stderr)

    # ---- game directory template
    tpl = out / "game-template"
    (tpl / "mods").mkdir(parents=True, exist_ok=True)
    (tpl / "options.txt").write_text("\n".join([
        "onboardAccessibility:false", "skipMultiplayerWarning:true", "tutorialStep:none", "joinedFirstServer:true",
        "pauseOnLostFocus:false", "narrator:0", "soundCategory_master:0.0", "renderDistance:2",
        "simulationDistance:5", "maxFps:30", "graphicsMode:0", "fullscreen:false", "telemetryOptInExtra:false",
    ]) + "\n")

    launch = {
        "minecraft": a.mc, "loader": loader, "mainClass": profile["mainClass"],
        "classpath": fabric_cp + classpath + [str(out / "client.jar")],
        "assetIndex": idx["id"], "assetsDir": str(out / "assets"), "versionName": f"fabric-loader-{loader}-{a.mc}",
    }
    (out / "launch.json").write_text(json.dumps(launch, indent=2))
    print(f"Prepared Minecraft {a.mc} + Fabric Loader {loader} ({len(launch['classpath'])} classpath entries)")


if __name__ == "__main__":
    main()
