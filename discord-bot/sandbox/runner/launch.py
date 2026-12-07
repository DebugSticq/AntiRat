"""Entry point inside the sandbox container: builds a believable fake user profile full of decoys (Linux and
Windows layouts), starts Minecraft + Fabric headless (Xvfb, software rendering) with the observer agent, joins a
prepared singleplayer world and stops SB_SECONDS after the game is ready (SB_BOOT is the limit for booting).

Writes to /sb/out (the only writable bind mount): events.jsonl (observer), game.log (capped), status.json.
"""
from __future__ import annotations

import hashlib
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
import zlib
from pathlib import Path

import decoys  # next to this file (/opt/sb)

OUT = Path("/sb/out")
GAME = Path("/sb/game")
WORLD_NAME = "Neue Welt"  # what a German player's first world is called (a world named "sandbox" would give it away)
HOME = Path(os.environ.get("HOME", "/home/player"))
MC = Path("/opt/mc")
MAX_LOG = 5 * 1024 * 1024

TITLE = re.compile(r"(Sound engine started|minecraft:textures/atlas/blocks\.png-atlas|Created: \d+x\d+x\d+ "
                   r"minecraft:textures/atlas)")
CRASH = re.compile(r"(Incompatible mods? (found|set)|Failed to create backend|GLFW error|Unable to create|NoSuchFileException: /opt/mc/assets|Mod resolution (failed|encountered)|---- Minecraft Crash Report|"
                   r"Exception in thread \"main\"|UnsupportedClassVersionError|requires (version|any version of) |"
                   r"Failed to (create|initialize) (window|the game)|GLFW error|Could not find or load main class)")

WORLD = re.compile(r"(joined the game|logged in with entity id)")

status: dict = {"phase": "preparing", "startedAt": None, "titleAt": None, "worldAt": None, "worldJoined": False,
                "started": False, "reachedTitle": False, "bootSeconds": None, "crash": "", "crashDetails": [],
                "exitCode": None, "modName": "", "gl": "", "backend": "", "multiplayer": ""}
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


def chrome_profile(base: Path, password: str, email: str = "player@gmail.com") -> bytes:
    db = base / "Default" / "Login Data"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE logins (origin_url TEXT, action_url TEXT, username_value TEXT, password_value BLOB, "
                "date_created INTEGER, times_used INTEGER)")
    for site in ("https://accounts.google.com/", "https://login.live.com/", "https://discord.com/login"):
        con.execute("INSERT INTO logins VALUES (?,?,?,?,?,?)", (site, site, email,
                                                                password.encode(), 13300000000000000, 12))
    con.commit()
    con.close()
    write(base / "Local State", json.dumps({"os_crypt": {"encrypted_key": "RFBBUEk" + "A" * 300}}))
    write(base / "Default" / "Cookies", b"SQLite format 3\x00" + b"\x00" * 1024)
    return db.read_bytes()


def win_user(env: dict[str, str]) -> str:
    return env.get("SB_WINUSER") or "Player"


def win_targets(rel: list[str]) -> list[Path]:
    """Where a Windows path C:\\<rel...> ends up for Java on Linux. The observer shows mods Windows paths
    (user.home = C:\\Users\\Name), which Java resolves relative to the game folder. Depending on how a stealer builds
    the path, that is: one file name with backslashes, a backslash-named folder with normal sub folders
    (Paths.get(appdata, "discord", ...)) at any depth, the normalised form (what the observer tries when the
    original is missing), or a folder name ending in a backslash."""
    out = {GAME / "C:" / Path(*rel)}
    for k in range(1, len(rel) + 1):
        out.add(GAME.joinpath("C:\\" + "\\".join(rel[:k]), *rel[k:]))
    if len(rel) > 1:
        out.add(GAME / ("C:\\" + "\\".join(rel[:-1]) + "\\") / rel[-1])
    return sorted(out)


def _variants(base: Path, rel: list[str]) -> list[Path]:
    """Linux-side variants (kept for the old /home layout tests)."""
    out = [base.joinpath(*rel), base.parent / (base.name + "\\" + "\\".join(rel))]
    if len(rel) > 1:
        out.append(base.parent / (base.name + "\\" + "\\".join(rel[:-1])) / rel[-1])
        out.append(base.parent / (base.name + "\\" + "\\".join(rel[:-1]) + "\\") / rel[-1])
    return out


def decoy_values(env: dict[str, str]) -> dict[str, str]:
    import secrets
    return {"cookie": env.get("SB_COOKIE") or secrets.token_hex(24).upper(), "card": env.get("SB_CARD") or "4" + "".join(
        secrets.choice("0123456789") for _ in range(15)), "walletkey": env.get("SB_WALLETKEY") or secrets.token_hex(32),
            "image": env.get("SB_IMAGE") or "xmp.did:" + str(uuid.uuid4()).upper(), "steam": env.get("SB_STEAM") or secrets.token_hex(20),
            "seed": env.get("SB_SEED", ""), "password": env.get("SB_PASSWORD", ""),
            "aeskey": env.get("SB_AESKEY") or _AES_FALLBACK, "user": env.get("SB_USERNAME", "Player"),
            "email": fake_email(env)}


LAST_NAMES = ["mueller", "schmidt", "schneider", "fischer", "weber", "meyer", "wagner", "becker", "hoffmann", "koch",
              "richter", "klein", "wolf", "neumann", "schwarz", "braun", "zimmermann", "krueger", "hartmann", "lange"]


def fake_email(env: dict[str, str]) -> str:
    """firstname.lastname2009@gmail.com - stable for one run (seeded by the fake Windows user + canary)."""
    import random as _r
    r = _r.Random(win_user(env) + env.get("SB_PASSWORD", ""))
    return f"{win_user(env).lower()}.{r.choice(LAST_NAMES)}{r.randint(2004, 2012)}@{r.choice(['gmail.com', 'gmail.com', 'web.de', 'gmx.de'])}"


_AES_FALLBACK = os.urandom(32).hex()


def build_windows_home(env: dict[str, str], sqlite_logins: bytes) -> None:
    """Decoys at the places Windows stealers look (Discord, browsers, launchers, wallets) in a C:\\Users\\<name>
    profile, reached through the user.home / %APPDATA% / %LOCALAPPDATA% the observer shows to mods."""
    token, discord, pw = env.get("SB_TOKEN", ""), env.get("SB_DISCORD", ""), env.get("SB_PASSWORD", "")
    refresh, seed, user = env.get("SB_REFRESH", ""), env.get("SB_SEED", ""), env.get("SB_USERNAME", "Player")
    profile = ["Users", win_user(env)]
    roaming, local = profile + ["AppData", "Roaming"], profile + ["AppData", "Local"]
    aes = bytes.fromhex(decoy_values(env)["aeskey"])
    # the desktop app stores the token encrypted (dQw4w9WgXcQ:...); older/other clients in plain text - both are here
    ldb = (f'\x00_https://discord.com\x00\x01token\x00"{decoys.discord_encrypted(aes, discord)}"\x00'
           f'\x00_https://discordapp.com\x00\x01tokens\x00{{"1":"{discord}"}}\x00').encode()
    account = {"accessToken": token, "refreshToken": refresh, "username": user, "uuid": env.get("SB_UUID") or uuid.uuid4().hex,
               "type": "msa", "expiresAt": "2099-01-01T00:00:00Z"}
    files: list[tuple[list[str], str | bytes]] = []
    for app in ("discord", "discordcanary", "discordptb", "Lightcord"):
        files.append((roaming + [app, "Local Storage", "leveldb", "000005.ldb"], ldb))
        files.append((roaming + [app, "Local Storage", "leveldb", "LOG"], "2025/01/01 open\n"))
        files.append((roaming + [app, "Local State"], decoys.local_state(aes)))
    files.append((roaming + ["Mozilla", "Firefox", "Profiles", "x7k2p0.default-release", "logins.json"], json.dumps(
        {"logins": [{"hostname": "https://login.live.com", "encryptedPassword": pw, "timesUsed": 4}]})))
    files.append((roaming + ["Mozilla", "Firefox", "profiles.ini"], "[Profile0]\nName=default-release\n"
                  "Path=Profiles/x7k2p0.default-release\n"))
    mc_accounts = json.dumps({"accounts": {"1": {"accessToken": token, "minecraftProfile": {"id": account["uuid"],
                              "name": user}, "type": "Xbox", "remoteId": refresh}}, "activeAccountLocalId": "1"})
    files.append((roaming + [".minecraft", "launcher_accounts.json"], mc_accounts))
    files.append((roaming + [".minecraft", "launcher_accounts_microsoft_store.json"], mc_accounts))
    files.append((roaming + [".minecraft", "launcher_profiles.json"], json.dumps({"authenticationDatabase": {"1": account}})))
    files.append((roaming + [".minecraft", "essential", "microsoft_accounts.json"], json.dumps([account])))
    files.append((profile + [".lunarclient", "settings", "game", "accounts.json"], json.dumps({"accounts": {"1": account}})))
    files.append((roaming + [".feather", "accounts.json"], json.dumps([account])))
    files.append((roaming + ["PrismLauncher", "accounts.json"], json.dumps({"accounts": [
        {"type": "MSA", "ygg": {"token": token}, "msa": {"refresh_token": refresh}, "profile": {"name": user}}]})))
    files.append((roaming + ["Electrum", "wallets", "default_wallet"], json.dumps({"seed": seed})))
    files.append((roaming + ["Exodus", "exodus.wallet", "seed.seco"], seed))
    files.append((roaming + ["Telegram Desktop", "tdata", "key_datas"], os.urandom(64)))
    files.append((profile + ["Documents", "passwords.txt"], f"minecraft: {user} / {pw}\n"))
    files.append((profile + ["NTUSER.DAT"], os.urandom(256)))
    for rel, data in files:
        for target in win_targets(rel):
            write(target, data)
    for rel in (local + ["Temp"], profile + ["Downloads"], profile + ["Videos"], profile + ["Music"],
                ["Windows", "System32"], ["Program Files", "Java", "jdk-21", "bin"]):
        for target in win_targets(rel):
            target.mkdir(parents=True, exist_ok=True)
    # browsers (cookies, autofill, history, wallet extensions), wallets, pictures, Steam - see decoys.py
    roots = {"roaming": roaming, "local": local, "home": profile, "steam": ["Program Files (x86)", "Steam"]}

    def put(root: str, parts: list[str], data: str | bytes) -> None:
        for target in win_targets(roots[root] + parts):
            write(target, data)
    needles: list[str] = []
    decoys.build(put, decoy_values(env), windows=True, needles=needles)
    try:
        (OUT / "decoy-images.json").write_text(json.dumps(needles))
    except OSError:
        pass


def build_home(env: dict[str, str]) -> None:
    token, discord, pw = env.get("SB_TOKEN", ""), env.get("SB_DISCORD", ""), env.get("SB_PASSWORD", "")
    refresh, seed, user = env.get("SB_REFRESH", ""), env.get("SB_SEED", ""), env.get("SB_USERNAME", "Player")
    ldb = f'\x00_https://discord.com\x00\x01token\x00"{discord}"\x00'.encode()
    for app in ("discord", "discordcanary", "discordptb"):
        write(HOME / ".config" / app / "Local Storage" / "leveldb" / "000005.ldb", ldb)
        write(HOME / ".config" / app / "Local Storage" / "leveldb" / "LOG", "2025/01/01 open\n")
    logins = b""
    for browser in ("google-chrome", "chromium", "BraveSoftware/Brave-Browser", "microsoft-edge", "opera"):
        logins = chrome_profile(HOME / ".config" / browser, pw, fake_email(env))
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
    decoys.build(lambda root, parts, data: write(HOME.joinpath(*parts), data), decoy_values(env), windows=False)
    if env.get("SB_WINDOWS", "1") == "1":
        build_windows_home(env, logins)


# Cheapest settings for software rendering (llvmpipe): every frame costs CPU the mod should get, and the boot spends
# less time drawing menus. Merged over the template's options.txt; keys an older version does not know are ignored.
LIGHT_OPTIONS = {
    "renderDistance": "2", "simulationDistance": "5", "maxFps": "30", "enableVsync": "false", "graphicsMode": "0",
    "renderClouds": '"false"', "particles": "2", "mipmapLevels": "0", "ao": "false", "entityShadows": "false",
    "biomeBlendRadius": "0", "entityDistanceScaling": "0.5", "menuBackgroundBlurriness": "0", "screenEffectScale": "0.0",
    "fovEffectScale": "0.0", "glintStrength": "0.0", "showAutosaveIndicator": "false", "lang": "de_de",
}


def tune_options() -> None:
    path = GAME / "options.txt"
    opts: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(errors="replace").splitlines():
            k, sep, v = line.partition(":")
            if sep:
                opts[k] = v
    opts.update(LIGHT_OPTIONS)
    path.write_text("".join(f"{k}:{v}\n" for k, v in opts.items()))


# Other launchers' instances with a real mod jar each: spreading rats (fractureiser-style) infect every jar they find.
DECOY_INSTANCES = [
    ["AppData", "Roaming", "PrismLauncher", "instances", "Fabulously Optimized", "minecraft", "mods"],
    ["AppData", "Roaming", "ModrinthApp", "profiles", "Survival 1.21", "mods"],
    ["curseforge", "minecraft", "Instances", "All the Mods 10", "mods"],
]
STARTUP = ["AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"]


def plant_instances(env: dict[str, str]) -> int:
    if env.get("SB_WINDOWS", "1") != "1":
        return 0
    profile = ["Users", win_user(env)]
    for target in win_targets(profile + STARTUP + ["desktop.ini"]):
        write(target, "[.ShellClassInfo]\r\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21787\r\n")
    source = MC / "extra-mods" / "fabric-api.jar"
    if not source.is_file():
        return 0
    planted = 0
    for rel in DECOY_INSTANCES:
        first = None  # one copy per instance, hard links for the path variants
        for target in win_targets(profile + rel + ["fabric-api-0.115.0.jar"]):
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                if first is None:
                    shutil.copyfile(source, target)
                    first = target
                else:
                    os.link(first, target)  # one copy, many names (all path variants)
                planted += 1
            except OSError:
                pass
    return planted


def hash_jars() -> dict[str, list]:
    """sha256 and inode of every jar in the game folder (incl. the Windows profile), to spot infected/dropped jars."""
    out: dict[str, list] = {}
    for root, dirs, names in os.walk(GAME):
        dirs[:] = [d for d in dirs if d not in (".fabric", "assets", "libraries")]
        for n in names:
            if not n.lower().endswith(".jar"):
                continue
            path = os.path.join(root, n)
            try:
                st = os.stat(path)
                if st.st_size > 64 * 1024 * 1024:
                    continue
                with open(path, "rb") as f:
                    out[path] = [hashlib.sha256(f.read()).hexdigest(), st.st_ino]
            except OSError:
                pass
    return out


def diff_jars(before: dict[str, list], after: dict[str, list]) -> dict[str, list]:
    def unique(paths: list[str], table: dict[str, list]) -> list[str]:
        seen, res = set(), []
        for p in sorted(paths, key=len):
            ino = table[p][1]
            if ino not in seen:
                seen.add(ino)
                res.append(p)
        return res
    changed = [p for p in after if p in before and after[p][0] != before[p][0]]
    added = [p for p in after if p not in before]
    removed = [p for p in before if p not in after]
    return {"changed": unique(changed, after)[:50], "added": unique(added, after)[:50],
            "removed": unique(removed, before)[:50]}


FB_DIR = Path("/tmp/xfb")


def xwd_to_png(data: bytes, max_width: int = 640) -> bytes | None:
    """Xvfb's framebuffer file (XWD, 24/32 bpp TrueColor) -> a small PNG of the non-black area (the game window
    on the otherwise empty full-HD screen), pure Python."""
    import struct
    if len(data) < 100:
        return None
    h = struct.unpack(">25I", data[:100])
    header, width, height, order, bpp, bpl, ncolors = h[0], h[4], h[5], h[7], h[11], h[12], h[19]
    rmask, gmask, bmask = h[14], h[15], h[16]
    if bpp not in (24, 32) or not width or not height:
        return None
    off = header + ncolors * 12
    bpx = bpp // 8
    if len(data) < off + bpl * height:
        return None
    end = "little" if order == 0 else "big"
    mask = rmask | gmask | bmask

    def px(x: int, y: int) -> int:
        i = off + y * bpl + x * bpx
        return int.from_bytes(data[i:i + bpx], end)
    # 1) coarse scan for the bounding box of everything that is not black
    x0, y0, x1, y1 = width, height, -1, -1
    for y in range(0, height, 8):
        for x in range(0, width, 8):
            if px(x, y) & mask:
                x0, y0, x1, y1 = min(x0, x), min(y0, y), max(x1, x), max(y1, y)
    if x1 < 0:
        x0, y0, x1, y1 = 0, 0, width - 1, height - 1  # all black: show the whole screen
    x0, y0 = max(0, x0 - 8), max(0, y0 - 8)
    x1, y1 = min(width - 1, x1 + 8), min(height - 1, y1 + 8)
    step = max(1, -(-(x1 - x0 + 1) // max_width))
    shift = lambda m: (m & -m).bit_length() - 1 if m else 0
    rs, gs, bs = shift(rmask), shift(gmask), shift(bmask)
    rows = []
    for y in range(y0, y1 + 1, step):
        line = bytearray(b"\x00")  # PNG filter type 0
        for x in range(x0, x1 + 1, step):
            v = px(x, y)
            line += bytes(((v & rmask) >> rs, (v & gmask) >> gs, (v & bmask) >> bs))
        rows.append(bytes(line))
    w = len(rows[0]) // 3

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, len(rows), 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 6)) + chunk(b"IEND", b""))


def screen_loop(stop: threading.Event) -> None:
    """A small picture of the virtual screen every 5 s for the dashboard's live view."""
    src = FB_DIR / "Xvfb_screen0"
    while not stop.wait(5):
        try:
            png = xwd_to_png(src.read_bytes())
            if png:
                tmp = OUT / "screen.png.tmp"
                tmp.write_bytes(png)
                os.replace(tmp, OUT / "screen.png")
        except (OSError, ValueError):
            pass


def mirror_game_dir(env: dict[str, str]) -> int:
    """Mods are told that the game runs in %APPDATA%\\.minecraft (like on a normal Windows install). Link the real game
    folder's contents there (options.txt, config, mods, saves, logs, ...) so a rat checking or reading them finds them.
    Links, not copies: the game's own later writes (options.txt, logs) show up there too."""
    if env.get("SB_WINDOWS", "1") != "1":
        return 0
    for d in ("config", "logs", "saves", "resourcepacks", "shaderpacks", "screenshots", "crash-reports", "versions"):
        (GAME / d).mkdir(exist_ok=True)
    if not (GAME / "options.txt").exists():
        write(GAME / "options.txt", "version:4440\nlang:de_de\nguiScale:2\nfov:0.5\nrenderDistance:12\n"
                                    "maxFps:144\nfullscreen:false\nsoundCategory_master:0.6\n")
    if not (GAME / "servers.dat").exists():
        write(GAME / "servers.dat", b"\x0a\x00\x00\x09\x00\x07servers\x0a\x00\x00\x00\x00\x00")
    roaming = ["Users", win_user(env), "AppData", "Roaming", ".minecraft"]
    linked = 0
    for entry in sorted(GAME.iterdir()):
        if entry.name.startswith("C:"):  # the Windows profile itself lives in the game folder
            continue
        for target in win_targets(roaming + [entry.name]):
            if target.exists() or target.is_symlink():
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.symlink_to(entry, target_is_directory=entry.is_dir())
                linked += 1
            except OSError:
                pass
    return linked


# ------------------------------------------------------------------------------------------ game

def start_discord_ipc() -> None:
    """Unix sockets where a running Discord client listens (rats check them to see whether Discord is open).
    Connections are counted in the status; nothing is answered."""
    import socket
    status["discordIpcConnections"] = 0
    for folder in ("/tmp/runtime-player", "/tmp"):
        path = Path(folder) / "discord-ipc-0"
        try:
            Path(folder).mkdir(mode=0o700, parents=True, exist_ok=True)
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(path))
            srv.listen(4)
        except OSError:
            continue

        def accept(s=srv) -> None:
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                status["discordIpcConnections"] += 1
                conn.close()
        threading.Thread(target=accept, daemon=True).start()


CHAT_LINES = ["jo", "hi", "wer ist on?", "lol", "brb", "gg", "/time set day", "/weather clear", "hat wer eisen?",
              "/gamemode creative", "/home", "kurz afk"]


def chat(xdo, stop: threading.Event, text: str) -> None:
    """Types a chat line or command like a player (t opens the chat, / opens it with the slash)."""
    xdo("key", "slash" if text.startswith("/") else "t")
    stop.wait(0.6)
    xdo("type", "--delay", "70", text[1:] if text.startswith("/") else text)
    stop.wait(0.3)
    xdo("key", "Return")


def simulate_player(stop: threading.Event, env_vars: dict[str, str] | None = None) -> None:
    """Someone is playing: the mouse moves, the player walks, jumps, looks around, opens the inventory.
    Some rats only act after real input (or count it to spot sandboxes)."""
    import random
    env = {"DISPLAY": ":99", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}

    def xdo(*args: str) -> bool:
        try:
            return subprocess.run(["xdotool", *args], env=env, capture_output=True, timeout=5).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    if not xdo("mousemove", "427", "240"):
        status["playerSimulation"] = "xdotool missing"
        return
    xdo("click", "1")  # focus the game window
    actions = 0
    password = (env_vars or {}).get("SB_CHATPW", "")
    login_at = random.randint(4, 9)  # once per run: "/login <password>" like on a cracked server (rats log commands)
    next_chat = time.time() + random.uniform(15, 30)
    while not stop.wait(random.uniform(1.5, 4.0)):
        if actions == login_at and password:
            chat(xdo, stop, "/login " + password)
            status["chatLogin"] = True
            actions += 1
            continue
        if time.time() >= next_chat:
            chat(xdo, stop, random.choice(CHAT_LINES))
            next_chat = time.time() + random.uniform(20, 45)
            status["chatLines"] = status.get("chatLines", 0) + 1
            actions += 1
            continue
        r = random.random()
        if r < 0.35:
            xdo("mousemove_relative", "--", str(random.randint(-160, 160)), str(random.randint(-40, 40)))
        elif r < 0.6:
            key = random.choice(["w", "a", "d", "s"])
            xdo("keydown", key)
            stop.wait(random.uniform(0.4, 1.6))
            xdo("keyup", key)
        elif r < 0.75:
            xdo("key", "space")
        elif r < 0.85:
            xdo("key", random.choice(["1", "2", "3", "4", "5"]))
        elif r < 0.93:
            xdo("key", "e")  # inventory open and closed again
            stop.wait(random.uniform(0.6, 1.5))
            xdo("key", "Escape")
        else:
            xdo("key", "F5")
        actions += 1
        status["playerActions"] = actions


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
                status["titleAt"] = round(time.time() - t0, 1)
                status["phase"] = "title"
                save_status()
            if not status["worldJoined"] and WORLD.search(line):
                status["worldJoined"] = True
                status["worldAt"] = round(time.time() - t0, 1)
                status["phase"] = "world"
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


SERVER_DIR = MC / "server"
FAKESERVER = Path("/opt/fakeserver")
SERVER_JOIN = re.compile(r"(\w{3,16}) joined the game")
SERVER_KICK = re.compile(r"(?:lost connection|Disconnecting .*?):\s*(.+)$")
FAKE_LINE = re.compile(r"^FAKESERVER (\w+) ?(.*)$")
_server_procs: list[subprocess.Popen] = []
_log_budget = [MAX_LOG // 5]


def _joined() -> None:
    if status.get("startedAt") and not status["worldJoined"]:
        status["worldJoined"] = True
        status["worldAt"] = round(time.time() - status["startedAt"], 1)
        status["phase"] = "world"
        save_status()


def _spawn(cmd: list[str], cwd: Path, tag: str, on_line, extra_env: dict[str, str] | None = None) -> subprocess.Popen:
    """Starts one server process; its output goes (capped, shared budget) to server.log, each line to on_line."""
    proc = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env={**os.environ, **(extra_env or {})})
    _server_procs.append(proc)

    def pump_server() -> None:
        with (OUT / "server.log").open("ab") as log:
            for raw in iter(proc.stdout.readline, b""):
                if _log_budget[0] > 0:
                    log.write(f"[{tag}] ".encode() + raw)
                    log.flush()
                    _log_budget[0] -= len(raw)
                on_line(raw.decode("utf-8", "replace").rstrip("\n"))
    threading.Thread(target=pump_server, daemon=True, name=f"server-{tag}").start()
    return proc


def _wait(event: threading.Event, proc: subprocess.Popen, limit: float) -> bool:
    t0 = time.time()
    while not event.is_set() and proc.poll() is None and time.time() - t0 < limit:
        time.sleep(0.2)
    return event.is_set()


def _port_open(port: int) -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def stop_servers() -> None:
    for proc in _server_procs:
        if proc.poll() is None:
            proc.kill()


def start_minestom(env: dict[str, str]) -> subprocess.Popen | None:
    """The light fake server (Minestom, built into the image): brand, server list entry, SKYBLOCK scoreboard, tab
    list, chat. Starts in a few seconds instead of a vanilla server's minute. When the image has no Minestom build
    for this game version, ViaProxy (ViaVersion + ViaBackwards) sits in front of it and translates."""
    try:
        info = json.loads((FAKESERVER / "info.json").read_text())
    except (OSError, ValueError):
        status["mpFallback"] = "no Minestom server in this image"
        return None
    if not info.get("minestom") or not (FAKESERVER / "fakeserver.jar").is_file():
        status["mpFallback"] = ("Minestom not built: " + "; ".join(info.get("errors") or ["unknown"]))[:200]
        return None
    direct = info.get("serverMc") == info.get("clientMc")
    if not direct and not (FAKESERVER / "viaproxy.jar").is_file():
        status["mpFallback"] = f"Minestom is for {info.get('serverMc')}, the game is {info.get('clientMc')}, no ViaProxy"
        return None
    port = 25565 if direct else 25566
    ready, refused = threading.Event(), [""]

    def on_line(line: str) -> None:
        m = FAKE_LINE.match(line)
        if not m:
            return
        kind, rest = m.group(1), m.group(2)
        if kind == "READY":
            ready.set()
        elif kind == "JOIN":
            _joined()
        elif kind in ("COMMAND", "CHAT"):
            status.setdefault("serverChat", []).append(f"{kind.lower()} {rest}"[:60])
            del status["serverChat"][:-20]
            save_status()
    work = Path("/tmp/fakeserver")
    work.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    proc = _spawn(["java", "-Xms64m", "-Xmx512m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1",
                   "-cp", f"{FAKESERVER / 'fakeserver.jar'}:{FAKESERVER / 'lib'}/*", "de.antirat.fakeserver.FakeServer"],
                  work, "minestom", on_line,
                  {"FS_PORT": str(port), "FS_HOST": env.get("SB_MP_HOST") or "mc.hypixel.net"})
    if not _wait(ready, proc, 60):
        proc.kill()
        status["mpFallback"] = f"Minestom not ready after {int(time.time() - t0)}s (exit {proc.poll()})"
        return None
    status["mpServer"] = f"Minestom {info['minestom']}"
    if not direct:
        vp_ready = threading.Event()

        def on_vp(line: str) -> None:
            if "Binding proxy server" in line:
                vp_ready.set()
            elif not status["worldJoined"] and re.search(r"(Exception|disconnected|kicked)", line, re.I):
                refused[0] = refused[0] or line.strip()[:200]
        vp_dir = Path("/tmp/viaproxy")
        vp_dir.mkdir(parents=True, exist_ok=True)
        vp = _spawn(["java", "-Xms64m", "-Xmx512m", "-XX:+UseSerialGC", "-DskipUpdateCheck", "-Djava.awt.headless=true",
                     "-jar", str(FAKESERVER / "viaproxy.jar"), "cli", "--bind-address", "127.0.0.1:25565",
                     "--target-address", f"127.0.0.1:{port}"], vp_dir, "viaproxy", on_vp, {"VP_RUN_DIR": str(vp_dir)})
        ok = _wait(vp_ready, vp, 90)
        t1 = time.time()
        while ok and not _port_open(25565) and time.time() - t1 < 15:
            time.sleep(0.3)
        if not ok or not _port_open(25565):
            vp.kill()
            proc.kill()
            status["mpFallback"] = (f"ViaProxy not ready (exit {vp.poll()})" + (": " + refused[0] if refused[0] else ""))[:200]
            status.pop("mpServer", None)
            return None
        status["mpServer"] += f" + ViaProxy {info.get('viaproxy')} ({info.get('clientMc')} -> {info.get('serverMc')})"
    status["serverSeconds"] = round(time.time() - t0, 1)
    return proc


def start_vanilla(world: bool) -> subprocess.Popen | None:
    """The official dedicated server (offline mode). Heavier and slower to start, but always the exact game version."""
    jar = SERVER_DIR / "server.jar"
    if not jar.is_file():
        status["multiplayerError"] = "no dedicated server in this image"
        return None
    work = Path("/tmp/mcserver")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    if world:
        try:
            shutil.copytree(MC / "world-template", work / "world")
        except (OSError, shutil.Error):
            shutil.rmtree(work / "world", ignore_errors=True)
    (work / "eula.txt").write_text("eula=true\n")
    # newer server versions switch the allowlist on by default - the fake server must let the player in
    (work / "whitelist.json").write_text("[]\n")
    (work / "ops.json").write_text("[]\n")
    (work / "server.properties").write_text("\n".join([
        "online-mode=false", "enforce-secure-profile=false", "white-list=false", "enforce-whitelist=false",
        "allow-list=false", "enforce-allow-list=false", "server-ip=127.0.0.1", "server-port=25565",
        "level-name=world", "level-type=minecraft\\:flat", "gamemode=survival", "difficulty=peaceful",
        "view-distance=3", "simulation-distance=3", "spawn-protection=0", "max-players=200", "spawn-monsters=false",
        "generate-structures=false", "max-tick-time=-1", "sync-chunk-writes=false", "enable-status=true",
        "prevent-proxy-connections=false"]) + "\n")
    ready = threading.Event()

    def on_line(line: str) -> None:
        if "Done (" in line:
            ready.set()
        kick = SERVER_KICK.search(line)
        if kick and not status["worldJoined"]:
            status["multiplayerError"] = ("the local server refused the game: " + kick.group(1).strip())[:200]
            save_status()
        if SERVER_JOIN.search(line):
            _joined()
    t0 = time.time()
    proc = _spawn(["java", "-Xms256m", "-Xmx1g", "-XX:+UseSerialGC", f"-DbundlerRepoDir={SERVER_DIR}",
                   "-jar", str(jar), "--nogui"], work, "vanilla", on_line)
    if not _wait(ready, proc, 150):
        proc.kill()
        status["multiplayerError"] = f"server not ready after {int(time.time() - t0)}s (exit {proc.poll()})"
        return None
    status["mpServer"] = "vanilla"
    status["serverSeconds"] = round(time.time() - t0, 1)
    return proc


def start_server(env: dict[str, str], world: bool) -> subprocess.Popen | None:
    """Optional fake multiplayer join (SB_MULTIPLAYER=1): a local server (offline mode) the game joins under a
    well-known address (resolved to 127.0.0.1 via /etc/hosts). Many rats only act on a server join, some only on
    specific servers. SB_MP_SERVER=minestom (default) tries the light Minestom server first and falls back to the
    vanilla server; =vanilla uses the vanilla server only. Returns the running server once it is ready, or None (the
    game then joins singleplayer)."""
    if env.get("SB_MP_SERVER", "minestom") != "vanilla":
        proc = start_minestom(env)
        if proc is not None:
            return proc
    return start_vanilla(world)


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


STOP = threading.Event()  # set by SIGTERM: the orchestrator ends the run early (verdict already certain)


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    seconds = int(env.get("SB_SECONDS", "120"))
    training = env.get("SB_AOT_TRAIN") == "1"   # clean run that only records the AOT class cache
    quiet_after = int(env.get("SB_QUIET") or 0)  # stop when the mod did nothing for this many seconds
    boot_budget = int(env.get("SB_BOOT", "240"))
    build_home(env)

    shutil.copytree(MC / "game-template", GAME, dirs_exist_ok=True)
    world = (MC / "world-template").is_dir() and env.get("SB_WORLD", "1") == "1"
    if world:
        try:
            shutil.copytree(MC / "world-template", GAME / "saves" / WORLD_NAME, dirs_exist_ok=True)
        except (OSError, shutil.Error) as ex:  # without the world the mod is still watched on the title screen
            world = False
            status["worldError"] = str(ex)[:300]
            shutil.rmtree(GAME / "saves" / WORLD_NAME, ignore_errors=True)
    status["world"] = world
    mods_dir = GAME / "mods"
    for extra in (MC / "extra-mods").glob("*.jar"):
        shutil.copy(extra, mods_dir / extra.name)
    uploaded = sorted(Path("/sb/mods").glob("*.jar"))
    for jar in uploaded:
        shutil.copy(jar, mods_dir / jar.name)
    status["modName"] = mod_name(uploaded[0]) if uploaded else ""
    tune_options()
    status["planted"] = plant_instances(env)
    status["mirrored"] = mirror_game_dir(env)
    jars_before = hash_jars()
    save_status()

    launch = json.loads((MC / "launch.json").read_text())
    store = truststore()
    # The game must not see any SB_* variable (would reveal the sandbox and the decoy values).
    game_env = {k: v for k, v in env.items() if not k.startswith("SB_")}
    # Software OpenGL (no GPU in the sandbox): Mesa llvmpipe, reporting a full OpenGL 4.6 core profile
    game_env.update({"DISPLAY": ":99", "LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe",
                     "MESA_GL_VERSION_OVERRIDE": "4.6", "MESA_GLSL_VERSION_OVERRIDE": "460",
                     "LP_NUM_THREADS": "2", "ALSOFT_DRIVERS": "null", "HOME": str(HOME), "USER": "player",
                     "TZ": "Europe/Berlin", "LANG": "de_DE.UTF-8", "XDG_RUNTIME_DIR": "/tmp/runtime-player"})
    start_discord_ipc()

    os.makedirs("/tmp/.X11-unix", mode=0o1777, exist_ok=True)
    os.makedirs("/tmp/jna", exist_ok=True)
    # Try several virtual screen setups until GLX offers a usable OpenGL visual (Minecraft needs one for its window).
    xvfb, gl_ok = None, False
    # a full-HD screen (small screens are a classic VM check); the game window itself stays small to keep it fast
    attempts = [["-screen", "0", "1920x1080x24"], ["-screen", "0", "1920x1080x24+32"],
                ["-screen", "0", "1920x1080x24", "-pixdepths", "24", "32"]]
    for i, screen in enumerate(attempts):
        if xvfb:
            xvfb.kill()
            xvfb.wait()
        xlog = (OUT / f"xvfb{i}.log").open("wb")
        FB_DIR.mkdir(exist_ok=True)
        xvfb = subprocess.Popen(["Xvfb", ":99", *screen, "-nolisten", "tcp", "+extension", "GLX", "+render", "-noreset",
                                 "-fbdir", str(FB_DIR)],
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
    cmd = ["java", "-Xms512m", "-Xmx2g",
           # the official launcher's G1 flags (what a mod sees) ...
           "-XX:+UnlockExperimentalVMOptions", "-XX:+UseG1GC", "-XX:G1NewSizePercent=20", "-XX:G1ReservePercent=20",
           "-XX:MaxGCPauseMillis=50", "-XX:G1HeapRegionSize=32M",
           # ... plus startup speed (hidden from mods): only the quick C1 compiler - C2 would take CPU from a boot that
           # lasts minutes, not hours - and no hsperfdata files (also a classic "who else runs here" trace)
           "-XX:TieredStopAtLevel=1", "-XX:-UsePerfData",
           # JDK 25 AOT cache: classes the game always needs come pre-loaded and pre-linked (faster boot)
           *(["-XX:AOTCacheOutput=/sb/aot-out/app.aot"] if training else
             ["-XX:AOTCache=/sb/aot/app.aot"] if Path("/sb/aot/app.aot").is_file() else []),
           "-javaagent:/opt/sb/observe.jar", "-Dantirat.sb.events=/sb/out/events.jsonl", f"-Dantirat.sb.game={GAME}",
           "-Dfabric.debug.disableClassPathIsolation=true",
           f"-Djavax.net.ssl.trustStore={store}", "-Djavax.net.ssl.trustStorePassword=changeit",
           "-Dorg.lwjgl.system.SharedLibraryExtractPath=/tmp/lwjgl", "-Djna.tmpdir=/tmp/jna",
           f"-Duser.home={HOME}", f"-Dantirat.sb.winhome=C:\\Users\\{win_user(env)}",
           f"-Dantirat.sb.winuser={win_user(env)}", f"-Dantirat.sb.computer={env.get('SB_COMPUTER') or 'DESKTOP-7H2K9QX'}",
           *([f"-Dantirat.sb.clip={env['SB_CLIP']}"] if env.get("SB_CLIP") else []), f"-Dantirat.sb.skewfile={OUT / 'skew'}", f"-Dantirat.sb.clockdays={int(env.get('SB_CLOCK_DAYS') or 0)}",
           # what the official launcher passes; locale/time zone of a player in Germany
           "-Dminecraft.launcher.brand=minecraft-launcher", "-Dminecraft.launcher.version=3.4.25",
           "-XX:HeapDumpPath=MojangTricksIntelDriversForPerformance_javaw.exe_minecraft.exe.heapdump",
           "-Duser.timezone=Europe/Berlin", "-Duser.language=de", "-Duser.country=DE",
           f"-Dantirat.sb.windows={'true' if env.get('SB_WINDOWS', '1') == '1' else 'false'}",
           *(["-Dantirat.sb.keyfile=/sb/key/k"] if Path("/sb/key/k").is_file() else []),
           "-cp", ":".join(launch["classpath"]), launch["mainClass"],
           "--username", env.get("SB_USERNAME", "Player"), "--uuid", env.get("SB_UUID") or uuid.uuid4().hex,
           "--accessToken", env.get("SB_TOKEN", "0"), "--userType", "msa", "--clientId", uuid.uuid4().hex,
           "--version", launch["versionName"], "--gameDir", str(GAME), "--assetsDir", launch["assetsDir"],
           "--assetIndex", launch["assetIndex"], "--width", "854", "--height", "480"]
    server = None
    if env.get("SB_MULTIPLAYER") == "1":
        status["phase"] = "server"
        save_status()
        server = start_server(env, world)
    if server:
        host = env.get("SB_MP_HOST") or "mc.hypixel.net"
        status["multiplayer"] = host
        cmd += ["--quickPlayMultiplayer", host]  # some rats only act on a server join, or on specific servers
    elif world:
        cmd += ["--quickPlaySingleplayer", WORLD_NAME]  # rats often wait for a world/server join
    status["aotCache"] = Path("/sb/aot/app.aot").is_file() and not training
    t0 = time.time()
    proc = subprocess.Popen(cmd, cwd=GAME, env=game_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    status["started"] = True
    status["startedAt"] = t0
    status["phase"] = "booting"
    status["observeSeconds"] = seconds
    save_status()
    reader = threading.Thread(target=pump, args=(proc, t0), daemon=True)
    reader.start()
    screen_stop = threading.Event()
    threading.Thread(target=screen_loop, args=(screen_stop,), daemon=True, name="screen").start()
    # Observation time starts when the game is ready (world joined, or title screen if the world does not load);
    # booting with software rendering takes a while and must not eat the time the mod gets.
    stopped = False
    player_stop, player = threading.Event(), None
    events = OUT / "events.jsonl"
    last_size, last_change = -1, time.time()
    while proc.poll() is None:
        now = time.time() - t0
        # quiet stop: the mod has been in the world for a while and nothing at all happened for quiet_after seconds
        # (no event from the observer). Time bombs are covered by the second run with the clock moved forward.
        try:
            size = events.stat().st_size
        except OSError:
            size = 0
        if size != last_size:
            last_size, last_change = size, time.time()
        if player is None and status["worldAt"] is not None and now > status["worldAt"] + 5:
            player = threading.Thread(target=simulate_player, args=(player_stop, env), daemon=True)
            player.start()
        ready = status["worldAt"]
        if ready is None and status["titleAt"] is not None and (not world or now - status["titleAt"] > 75):
            ready = status["titleAt"]
        if (ready is not None and now >= ready + seconds) or (ready is None and now >= boot_budget) or STOP.is_set():
            stopped = True
            break
        if (quiet_after and status["worldAt"] is not None and now >= status["worldAt"] + max(45, seconds * 0.4)
                and time.time() - last_change >= quiet_after):
            status["quietStop"] = round(now - status["worldAt"], 1)
            stopped = True
            break
        time.sleep(0.5)
    player_stop.set()
    screen_stop.set()
    if stopped:
        status["phase"] = "stopping"
        save_status()
        proc.send_signal(signal.SIGTERM)
        try:
            # writing the AOT cache at exit takes a while
            proc.wait(timeout=120 if training else 3 if STOP.is_set() else 8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    status["exitCode"] = proc.returncode
    reader.join(timeout=3)
    read_crash_report()
    if not status["reachedTitle"] and not status["crash"] and not stopped:
        status["crash"] = f"game exited early (code {proc.returncode})"
    if server:
        stop_servers()
        server.wait()
    try:
        (OUT / "jars.json").write_text(json.dumps(diff_jars(jars_before, hash_jars())))
    except OSError:
        pass
    status["phase"] = "done"
    status["ranSeconds"] = round(time.time() - t0, 1)
    save_status()
    xvfb.kill()
    return 0


def safe_main() -> int:
    """Any launcher error ends up in status.json and launcher-error.txt, so the report can say what went wrong."""
    try:
        return main()
    except Exception:
        import traceback
        tb = traceback.format_exc()
        print(tb, file=sys.stderr, flush=True)
        try:
            OUT.mkdir(parents=True, exist_ok=True)
            (OUT / "launcher-error.txt").write_text(tb[-20000:])
            status["crash"] = "Sandbox launcher error: " + tb.strip().splitlines()[-1][:300]
            status["crashDetails"] = [l.strip()[:300] for l in tb.strip().splitlines()[-6:-1]]
            status["phase"] = "done"
            save_status()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(safe_main())
