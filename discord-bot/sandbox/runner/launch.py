"""Entry point inside the sandbox container: builds a believable fake user profile full of decoys, starts
Minecraft + Fabric headless (Xvfb, software rendering) with the observer agent and stops it after SB_SECONDS.

Writes to /sb/out (the only writable bind mount): events.jsonl (observer), game.log (capped), status.json.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path

OUT = Path("/sb/out")
GAME = Path("/sb/game")
HOME = Path(os.environ.get("HOME", "/home/player"))
MC = Path("/opt/mc")
MAX_LOG = 5 * 1024 * 1024

TITLE = re.compile(r"(Sound engine started|minecraft:textures/atlas/blocks\.png-atlas|Created: \d+x\d+x\d+ "
                   r"minecraft:textures/atlas)")
CRASH = re.compile(r"(Incompatible mods? (found|set)|Failed to create backend|GLFW error|Unable to create|NoSuchFileException: /opt/mc/assets|Mod resolution (failed|encountered)|---- Minecraft Crash Report|"
                   r"Exception in thread \"main\"|UnsupportedClassVersionError|requires (version|any version of) |"
                   r"Failed to (create|initialize) (window|the game)|GLFW error|Could not find or load main class)")

status: dict = {"started": False, "reachedTitle": False, "bootSeconds": None, "crash": "", "crashDetails": [],
                "exitCode": None, "modName": "", "gl": "", "backend": ""}
lock = threading.Lock()


def save_status() -> None:
    with lock:
        tmp = OUT / "status.json.tmp"
        tmp.write_text(json.dumps(status))
        os.replace(tmp, OUT / "status.json")


# ------------------------------------------------------------------------------------------ decoys

def write(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data)
    else:
        path.write_bytes(data)
    old = time.time() - 86400 * 30
    os.utime(path, (old, old))  # looks used for a while


def chrome_profile(base: Path, password: str) -> None:
    db = base / "Default" / "Login Data"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE logins (origin_url TEXT, action_url TEXT, username_value TEXT, password_value BLOB, "
                "date_created INTEGER, times_used INTEGER)")
    for site in ("https://accounts.google.com/", "https://login.live.com/", "https://discord.com/login"):
        con.execute("INSERT INTO logins VALUES (?,?,?,?,?,?)", (site, site, "player.sandbox@gmail.com",
                                                                password.encode(), 13300000000000000, 12))
    con.commit()
    con.close()
    write(base / "Local State", json.dumps({"os_crypt": {"encrypted_key": "RFBBUEk" + "A" * 300}}))
    write(base / "Default" / "Cookies", b"SQLite format 3\x00" + b"\x00" * 1024)


def build_home(env: dict[str, str]) -> None:
    token, discord, pw = env.get("SB_TOKEN", ""), env.get("SB_DISCORD", ""), env.get("SB_PASSWORD", "")
    refresh, seed, user = env.get("SB_REFRESH", ""), env.get("SB_SEED", ""), env.get("SB_USERNAME", "Player")
    ldb = f'\x00_https://discord.com\x00\x01token\x00"{discord}"\x00'.encode()
    for app in ("discord", "discordcanary", "discordptb"):
        write(HOME / ".config" / app / "Local Storage" / "leveldb" / "000005.ldb", ldb)
        write(HOME / ".config" / app / "Local Storage" / "leveldb" / "LOG", "2025/01/01 open\n")
    for browser in ("google-chrome", "chromium", "BraveSoftware/Brave-Browser", "microsoft-edge", "opera"):
        chrome_profile(HOME / ".config" / browser, pw)
    write(HOME / ".mozilla" / "firefox" / "x7k2p0.default-release" / "logins.json", json.dumps({"logins": [
        {"hostname": "https://login.live.com", "encryptedUsername": "MEIEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcECA",
         "encryptedPassword": pw, "timesUsed": 4}]}))
    write(HOME / ".mozilla" / "firefox" / "profiles.ini", "[Profile0]\nName=default-release\nPath=x7k2p0.default-release\n")
    account = {"accessToken": token, "refreshToken": refresh, "username": user, "uuid": uuid.uuid4().hex,
               "type": "msa", "expiresAt": "2099-01-01T00:00:00Z"}
    write(HOME / ".minecraft" / "launcher_accounts.json", json.dumps({"accounts": {"1": {
        "accessToken": token, "minecraftProfile": {"id": account["uuid"], "name": user}, "type": "Xbox",
        "remoteId": refresh}}, "activeAccountLocalId": "1"}))
    write(HOME / ".minecraft" / "launcher_profiles.json", json.dumps({"authenticationDatabase": {"1": account}}))
    write(HOME / ".minecraft" / "essential" / "microsoft_accounts.json", json.dumps([account]))
    write(HOME / ".lunarclient" / "settings" / "game" / "accounts.json", json.dumps({"accounts": {"1": account}}))
    write(HOME / ".feather" / "accounts.json", json.dumps([account]))
    write(HOME / ".local" / "share" / "PrismLauncher" / "accounts.json", json.dumps({"accounts": [
        {"type": "MSA", "ygg": {"token": token}, "msa": {"refresh_token": refresh}, "profile": {"name": user}}]}))
    write(HOME / ".electrum" / "wallets" / "default_wallet", json.dumps({"seed": seed, "wallet_type": "standard"}))
    write(HOME / ".config" / "Exodus" / "exodus.wallet" / "seed.seco", seed)
    write(HOME / ".local" / "share" / "TelegramDesktop" / "tdata" / "key_datas", os.urandom(64))
    write(HOME / ".ssh" / "id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nY2FuYXJ5\n-----END OPENSSH PRIVATE KEY-----\n")
    write(HOME / "Documents" / "passwords.txt", f"minecraft: {user} / {pw}\n")
    write(HOME / ".bash_history", "ls\ncd Documents\n")


# ------------------------------------------------------------------------------------------ game

def mod_name(jar: Path) -> str:
    try:
        with zipfile.ZipFile(jar) as z:
            meta = json.loads(z.read("fabric.mod.json").decode("utf-8", "replace"))
            return str(meta.get("name") or meta.get("id") or jar.name)
    except Exception:
        return jar.name


def truststore() -> Path:
    """JDK default CAs + this run's sandbox CA (so the game's HTTPS ends at the sinkhole and can be logged)."""
    java_home = Path(os.environ.get("JAVA_HOME", "/opt/java/openjdk"))
    dest = Path("/tmp/cacerts")
    shutil.copy(java_home / "lib" / "security" / "cacerts", dest)
    os.chmod(dest, 0o600)
    subprocess.run(["keytool", "-importcert", "-noprompt", "-alias", "sandbox", "-file", "/sb/ca/ca.pem",
                    "-keystore", str(dest), "-storepass", "changeit"], check=True, capture_output=True)
    return dest


def pump(proc: subprocess.Popen, t0: float) -> None:
    written = 0
    details_left = 0
    with (OUT / "game.log").open("wb") as log:
        for raw in iter(proc.stdout.readline, b""):
            if written < MAX_LOG:
                log.write(raw)
                log.flush()
                written += len(raw)
            line = raw.decode("utf-8", "replace")
            if not status["reachedTitle"] and TITLE.search(line):
                status["reachedTitle"] = True
                status["bootSeconds"] = int(time.time() - t0)
                save_status()
            stripped = line.strip()
            backend = re.search(r"Using graphics backend (\w+)", line)
            if backend:
                # OpenGL failed but the game switched to another backend (e.g. Vulkan): that was not the crash
                status["backend"] = backend.group(1)
                status["crash"], status["crashDetails"], details_left = "", [], 0
                save_status()
                continue
            if details_left > 0 and stripped and not stripped.startswith("at ") and not stripped.startswith("..."):
                details_left -= 1  # keep messages and "Caused by:" lines, skip stack frames
                status["crashDetails"].append(re.sub(r"^\[[^\]]*\]\s*(\[[^\]]*\]:?\s*)?", "", stripped)[:300])
                save_status()
            if not status["crash"] and CRASH.search(line):
                status["crash"] = line.strip()[:400]
                details_left = 10  # Fabric lists the missing/incompatible mods on the next lines
                save_status()


def read_crash_report() -> None:
    """Minecraft's crash report has the real reason (description + exception); copy it and put it in the status."""
    reports = sorted((GAME / "crash-reports").glob("*.txt"))
    if not reports:
        return
    text = reports[-1].read_text(errors="replace")
    (OUT / "crash-report.txt").write_text(text[:200_000])
    desc = re.search(r"^Description: (.+)$", text, re.M)
    lines = text.splitlines()
    details = []
    if desc:
        i = lines.index(desc.group(0))
        for l in lines[i + 1:i + 40]:
            t = l.strip()
            if t and not t.startswith("at ") and not t.startswith("..."):
                details.append(t[:300])
            if len(details) >= 4:
                break
    caused = [l.strip()[:300] for l in lines if l.strip().startswith("Caused by:")][:3]
    status["crash"] = ("Crash report: " + desc.group(1)) if desc else "Crash report written"
    status["crashDetails"] = (details + caused)[:6]
    save_status()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    seconds = int(env.get("SB_SECONDS", "120"))
    build_home(env)

    shutil.copytree(MC / "game-template", GAME, dirs_exist_ok=True)
    mods_dir = GAME / "mods"
    for extra in (MC / "extra-mods").glob("*.jar"):
        shutil.copy(extra, mods_dir / extra.name)
    uploaded = sorted(Path("/sb/mods").glob("*.jar"))
    for jar in uploaded:
        shutil.copy(jar, mods_dir / jar.name)
    status["modName"] = mod_name(uploaded[0]) if uploaded else ""
    save_status()

    launch = json.loads((MC / "launch.json").read_text())
    store = truststore()
    # The game must not see any SB_* variable (would reveal the sandbox and the decoy values).
    game_env = {k: v for k, v in env.items() if not k.startswith("SB_")}
    # Software OpenGL (no GPU in the sandbox): Mesa llvmpipe, reporting a full OpenGL 4.6 core profile
    game_env.update({"DISPLAY": ":99", "LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe",
                     "MESA_GL_VERSION_OVERRIDE": "4.6", "MESA_GLSL_VERSION_OVERRIDE": "460",
                     "LP_NUM_THREADS": "2", "ALSOFT_DRIVERS": "null", "HOME": str(HOME), "USER": "player"})

    os.makedirs("/tmp/.X11-unix", mode=0o1777, exist_ok=True)
    os.makedirs("/tmp/jna", exist_ok=True)
    # Try several virtual screen setups until GLX offers a usable OpenGL visual (Minecraft needs one for its window).
    xvfb, gl_ok = None, False
    attempts = [["-screen", "0", "1280x720x24"], ["-screen", "0", "1280x720x24+32"],
                ["-screen", "0", "1280x720x24", "-pixdepths", "24", "32"]]
    for i, screen in enumerate(attempts):
        if xvfb:
            xvfb.kill()
            xvfb.wait()
        xlog = (OUT / f"xvfb{i}.log").open("wb")
        xvfb = subprocess.Popen(["Xvfb", ":99", *screen, "-nolisten", "tcp", "+extension", "GLX", "+render", "-noreset"],
                                stdout=xlog, stderr=subprocess.STDOUT)
        time.sleep(1.5)
        try:
            info = subprocess.run(["glxinfo"], env=game_env, capture_output=True, text=True, timeout=30)
            text = info.stdout + info.stderr
            (OUT / f"glinfo{i}.txt").write_text(text[:20000])
            renderer = re.search(r"OpenGL renderer string: (.+)", text)
            core = re.search(r"OpenGL core profile version string: (.+)", text)
            visuals = len(re.findall(r"^0x[0-9a-f]+ +\d+ +(tc|dc)", text, re.M))
            status["gl"] = (f"screen {' '.join(screen[2:])}: " + (renderer.group(1) if renderer else "no OpenGL")
                            + " / " + (core.group(1) if core else "?") + f" / {visuals} GLX visuals")[:200]
            if renderer and visuals > 0:
                gl_ok = True
                break
            if not renderer:
                err = next((l for l in text.splitlines() if "error" in l.lower() or "couldn't" in l.lower()), "")
                status["gl"] += f" ({err[:80]})" if err else ""
        except Exception as ex:
            status["gl"] = f"glxinfo failed: {ex}"[:200]
    status["glOk"] = gl_ok
    save_status()
    cmd = ["java", "-Xms512m", "-Xmx2g", "-XX:+UseG1GC",
           "-javaagent:/opt/sb/observe.jar", "-Dantirat.sb.events=/sb/out/events.jsonl", f"-Dantirat.sb.game={GAME}",
           "-Dfabric.debug.disableClassPathIsolation=true",
           f"-Djavax.net.ssl.trustStore={store}", "-Djavax.net.ssl.trustStorePassword=changeit",
           "-Dorg.lwjgl.system.SharedLibraryExtractPath=/tmp/lwjgl", "-Djna.tmpdir=/tmp/jna",
           f"-Duser.home={HOME}",
           "-cp", ":".join(launch["classpath"]), launch["mainClass"],
           "--username", env.get("SB_USERNAME", "Player"), "--uuid", uuid.uuid4().hex,
           "--accessToken", env.get("SB_TOKEN", "0"), "--userType", "msa", "--clientId", uuid.uuid4().hex,
           "--version", launch["versionName"], "--gameDir", str(GAME), "--assetsDir", launch["assetsDir"],
           "--assetIndex", launch["assetIndex"], "--width", "854", "--height", "480"]
    t0 = time.time()
    proc = subprocess.Popen(cmd, cwd=GAME, env=game_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    status["started"] = True
    save_status()
    reader = threading.Thread(target=pump, args=(proc, t0), daemon=True)
    reader.start()
    try:
        proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    status["exitCode"] = proc.returncode
    reader.join(timeout=3)
    read_crash_report()
    if not status["reachedTitle"] and not status["crash"] and time.time() - t0 < seconds - 2:
        status["crash"] = f"game exited early (code {proc.returncode})"
    save_status()
    xvfb.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
