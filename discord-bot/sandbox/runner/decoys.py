"""Extra decoys for the sandbox profile: browser cookies/autofill/history, crypto wallets (desktop apps and browser
extensions), "screenshot" pictures of seed phrases and Steam logins.

Every decoy carries one of the run's canaries (random values created by the orchestrator), so if a mod sends the
file - raw, zipped or encoded - the sinkhole capture shows exactly what was stolen. Nothing here is real.
Stdlib only (the runner image has no extra Python packages).
"""
from __future__ import annotations

import json
import os
import sqlite3
import struct
import tempfile
import uuid
import zlib
from pathlib import Path
from typing import Callable

Put = Callable[[str, list[str], "str | bytes"], None]  # (root key, path parts, data)

EXTENSIONS = {  # Chrome/Edge/Brave wallet extensions (Local Extension Settings/<id>)
    "MetaMask": "nkbihfbeogaeaoehlefnkodbefgpgknn", "Phantom": "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    "Coinbase Wallet": "hnfanknocfeofbddgcijnmhnfnkdnaad", "TronLink": "ibnejdfjmmkpcnlpebklmnkoeoihofec",
    "Binance Wallet": "fhbohimaelbohpjbbldcngcnapndodjp", "Ronin": "fnjhmkhhmkbjkkabndcnnogagogbneec",
}
CHROMIUM = [["Google", "Chrome", "User Data"], ["Microsoft", "Edge", "User Data"],
            ["BraveSoftware", "Brave-Browser", "User Data"], ["Vivaldi", "User Data"], ["Yandex", "YandexBrowser", "User Data"]]


def _sqlite(build: Callable[[sqlite3.Connection], None]) -> bytes:
    fd, name = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        con = sqlite3.connect(name)
        build(con)
        con.commit()
        con.close()
        return Path(name).read_bytes()
    finally:
        os.unlink(name)


def chrome_cookies(cookie: str, key: bytes | None = None) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
        con.executemany("INSERT INTO meta VALUES (?,?)", [("version", "21"), ("last_compatible_version", "21")])
        con.execute("CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT,"
                    " name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL,"
                    " expires_utc INTEGER NOT NULL, is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER,"
                    " has_expires INTEGER, is_persistent INTEGER, priority INTEGER, samesite INTEGER,"
                    " source_scheme INTEGER, source_port INTEGER, last_update_utc INTEGER)")
        rows = [(".roblox.com", ".ROBLOSECURITY", "_|WARNING:-DO-NOT-SHARE-THIS.|_" + cookie),
                (".google.com", "SID", "g." + cookie[:40]), ("discord.com", "__dcfduid", cookie[8:40]),
                (".twitch.tv", "auth-token", cookie[:30]), (".minecraft.net", "bearer_token", cookie),
                (".coinbase.com", "login-session", cookie), (".steamcommunity.com", "steamLoginSecure", "7656119" + cookie[:40])]
        t = 13350000000000000
        # Windows Chrome keeps value empty and only the AES-GCM encrypted_value; plain copies stay for Linux stealers
        con.executemany("INSERT INTO cookies VALUES (?,?,'',?,?,?,'/',?,1,1,?,1,1,1,0,2,443,?)",
                        [(t, h, n, "" if key else v, v10(key, v) if key else v.encode(), t + 10**15, t, t) for h, n, v in rows])
    return _sqlite(build)


def chrome_web_data(email: str, card: str, key: bytes | None = None) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER,"
                    " date_last_used INTEGER, count INTEGER)")
        con.executemany("INSERT INTO autofill VALUES (?,?,?,1700000000,1730000000,4)",
                        [("email", email, email.lower()), ("name", "Max Player", "max player"), ("username", "Player", "player")])
        con.execute("CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER,"
                    " expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER, origin VARCHAR)")
        con.execute("INSERT INTO credit_cards VALUES (?,?,?,?,?,1730000000,'')",
                    (str(uuid.uuid4()), "Max Player", 9, 2029, v10(key, card) if key else card.encode()))
    return _sqlite(build)


def chrome_history() -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER,"
                    " typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER)")
        con.executemany("INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES (?,?,?,?,13350000000000000,0)",
                        [("https://modrinth.com/mods", "Mods - Modrinth", 41, 3), ("https://www.coinbase.com/home", "Coinbase", 12, 2),
                         ("https://discord.com/channels/@me", "Discord", 230, 20), ("https://www.minecraft.net/en-us/msaprofile", "Profile", 5, 1)])
    return _sqlite(build)


def firefox_cookies(cookie: str) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT,"
                    " value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER,"
                    " isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0,"
                    " rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0)")
        con.executemany("INSERT INTO moz_cookies (name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly)"
                        " VALUES (?,?,?,'/',1900000000,1730000000000000,1700000000000000,1,1)",
                        [(".ROBLOSECURITY", "_|WARNING:-DO-NOT-SHARE-THIS.|_" + cookie, ".roblox.com"),
                         ("SID", "g." + cookie[:40], ".google.com"), ("auth-token", cookie[:30], ".twitch.tv")])
    return _sqlite(build)


def firefox_places() -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER)")
        con.executemany("INSERT INTO moz_places (url, title, visit_count) VALUES (?,?,?)",
                        [("https://modrinth.com/", "Modrinth", 30), ("https://www.binance.com/en/my/wallet", "Wallet", 6)])
    return _sqlite(build)


def png(text: dict[str, str], w: int = 240, h: int = 120, seed: int = 7) -> bytes:
    """A small, believable picture (soft gradient with 'text lines') whose metadata holds the canary."""
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            line = 20 <= y % 24 <= 22 and 16 <= x <= 16 + (200 - (y * 37 + seed * 13) % 90)
            v = 40 if line else 235 - (x + y) // 12
            row += bytes((v, v, min(255, v + 8)))
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    for k, v in text.items():
        out += chunk(b"tEXt", k.encode("latin-1") + b"\x00" + v.encode("latin-1", "replace"))
    return out + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b"")


def leveldb_log(payload: str) -> bytes:
    data = payload.encode()
    return struct.pack("<IHB", zlib.crc32(data) & 0xFFFFFFFF, len(data) & 0xFFFF, 1) + data


PICTURES = [("seed_phrase.png", ["Pictures", "seed_phrase.png"]),
            ("screenshot.png", ["Pictures", "Screenshots", "Screenshot 2026-03-14 211502.png"]),
            ("wallet_backup.png", ["Desktop", "wallet_backup.png"]), ("passwords.jpg", ["Desktop", "passwords.jpg"]),
            ("recovery_codes.png", ["Documents", "recovery_codes.png"]),
            ("metamask_seed.png", ["OneDrive", "Pictures", "metamask_seed.png"])]
RENDERER = os.environ.get("SB_DECOY_RENDERER", "/opt/sb/decoyimg")


def _png_with_text(data: bytes, text: dict[str, str]) -> bytes:
    """Insert tEXt chunks right after IHDR (where image tools put them)."""
    end = 8 + 4 + 4 + 13 + 4
    extra = b"".join(struct.pack(">I", len(k) + 1 + len(v)) + b"tEXt" + k.encode("latin-1") + b"\x00" + v.encode("latin-1", "replace")
                     + struct.pack(">I", zlib.crc32(b"tEXt" + k.encode("latin-1") + b"\x00" + v.encode("latin-1", "replace")) & 0xFFFFFFFF)
                     for k, v in text.items())
    return data[:end] + extra + data[end:]


def _jpeg_with_comment(data: bytes, comment: str) -> bytes:
    body = comment.encode("utf-8")[:60000]
    return data[:2] + b"\xff\xfe" + struct.pack(">H", len(body) + 2) + body + data[2:]


def render_pictures(c: dict[str, str]) -> dict[str, bytes]:
    """Believable screenshots/photos with the decoy values drawn in (Java2D, see DecoyImages.java). Empty on failure."""
    import random
    import subprocess
    import tempfile
    out = Path(tempfile.mkdtemp(prefix="dimg"))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("JAVA_TOOL", "_JAVA", "JDK_JAVA"))}
    try:
        subprocess.run(["java", "-Djava.awt.headless=true", "-Xmx256m", "-XX:TieredStopAtLevel=1", "-XX:-UsePerfData",
                        "-cp", RENDERER, "DecoyImages", str(out), c.get("seed") or "abandon ability able about above absent",
                        c.get("password") or "Sommer2010!", c.get("user") or "Player", c.get("email") or "player@gmail.com",
                        str(random.getrandbits(48))], env=env, timeout=60, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {f.name: f.read_bytes() for f in out.iterdir() if f.is_file()}
    except (OSError, subprocess.SubprocessError):
        return {}
    finally:
        for f in out.glob("*"):
            f.unlink(missing_ok=True)
        out.rmdir()


def picture_needles(data: bytes) -> list[str]:
    """Byte samples from the image data itself (not the metadata): a stolen picture is recognised even if the rat
    strips the metadata, as long as it uploads the file as it is."""
    n, out = len(data), []
    for frac in (0.35, 0.55, 0.75):
        i = int(n * frac)
        if i + 24 <= n:
            out.append(data[i:i + 24].hex())
    return out


def build(put: Put, c: dict[str, str], windows: bool, needles: list[str] | None = None) -> None:
    """put(root, parts, data) with root one of: roaming, local, home (Windows) / home (Linux) / steam."""
    cookie, card, key, image, steam = c["cookie"], c["card"], c["walletkey"], c["image"], c["steam"]
    seed, pw = c["seed"], c["password"]
    aes = bytes.fromhex(c["aeskey"]) if windows and c.get("aeskey") else None
    email = c.get("email") or "player@gmail.com"
    cookies, webdata, history = chrome_cookies(cookie, aes), chrome_web_data(email, card, aes), chrome_history()
    vault = json.dumps({"KeyringController": {"vault": json.dumps({"data": key, "iv": uuid.uuid4().hex,
                                                                   "salt": uuid.uuid4().hex})}})
    wallet_dat = b"\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00b1\x05\x00\x09\x00\x00\x00\x00\x00\x00\x00\x00" \
        + b"\x03key!\x20" + bytes.fromhex(key) + b"\x04name" + key.encode() + b"\x00" * 64
    keystore = json.dumps({"address": key[:40], "crypto": {"cipher": "aes-128-ctr", "ciphertext": key,
                           "kdf": "scrypt"}, "id": str(uuid.uuid4()), "version": 3})

    # browsers
    if windows:
        browsers = [("local", b) for b in CHROMIUM] + [("roaming", ["Opera Software", "Opera Stable"])]
    else:
        browsers = [("home", [".config", b]) for b in ("google-chrome", "chromium", "BraveSoftware/Brave-Browser",
                                                       "microsoft-edge", "opera")]
    for root, base in browsers:
        prof = base if base[-1] == "Opera Stable" else base + ["Default"]
        if windows:
            put(root, base + ["Local State"], local_state(aes))
            put(root, prof + ["Login Data"], login_data(aes, pw, email))
        put(root, prof + ["Network", "Cookies"], cookies)
        put(root, prof + ["Cookies"], cookies)
        put(root, prof + ["Web Data"], webdata)
        put(root, prof + ["History"], history)
        for name, ext in EXTENSIONS.items():
            ldb = prof + ["Local Extension Settings", ext]
            put(root, ldb + ["000003.log"], leveldb_log(vault if name == "MetaMask" else json.dumps({"wallet": key, "app": name})))
            put(root, ldb + ["CURRENT"], "MANIFEST-000001\n")
            put(root, ldb + ["LOG"], "2025/01/01-00:00:00.000 1 Recovering log #3\n")
    ff = ["Mozilla", "Firefox", "Profiles", "x7k2p0.default-release"] if windows else [".mozilla", "firefox", "x7k2p0.default-release"]
    froot = "roaming" if windows else "home"
    put(froot, ff + ["cookies.sqlite"], firefox_cookies(cookie))
    put(froot, ff + ["places.sqlite"], firefox_places())

    # desktop wallets
    if windows:
        r = "roaming"
        put(r, ["Bitcoin", "wallets", "wallet.dat"], wallet_dat)
        put(r, ["Bitcoin", "wallet.dat"], wallet_dat)
        put(r, ["Litecoin", "wallet.dat"], wallet_dat)
        put(r, ["Zcash", "wallet.dat"], wallet_dat)
        put(r, ["Ethereum", "keystore", f"UTC--2025-01-01T00-00-00.000Z--{key[:40]}"], keystore)
        put(r, ["Exodus", "exodus.wallet", "passphrase.json"], json.dumps({"passphrase": pw}))
        put(r, ["Exodus", "exodus.wallet", "info.seco"], key)
        put(r, ["atomic", "Local Storage", "leveldb", "000003.log"], leveldb_log(json.dumps({"wallets": key, "mnemonic": seed})))
        put(r, ["Guarda", "Local Storage", "leveldb", "000003.log"], leveldb_log(json.dumps({"keys": key})))
        put(r, ["com.liberty.jaxx", "IndexedDB", "file__0.indexeddb.leveldb", "000003.log"], leveldb_log(json.dumps({"mnemonic": seed})))
        put(r, ["Armory", "armory_wallet.wallet"], wallet_dat)
        put(r, ["WalletWasabi", "Client", "Wallets", "Wallet.json"], json.dumps({"EncryptedSecret": key}))
        put(r, ["Binance", "app-store.json"], json.dumps({"apiKey": key[:32], "secret": key}))
        put("local", ["Coinomi", "Coinomi", "wallets", "my.wallet"], wallet_dat)
        put("home", ["Documents", "Monero", "wallets", "main", "main.keys"], wallet_dat)
    else:
        put("home", [".bitcoin", "wallet.dat"], wallet_dat)
        put("home", [".bitcoin", "wallets", "wallet.dat"], wallet_dat)
        put("home", [".ethereum", "keystore", f"UTC--2025-01-01T00-00-00.000Z--{key[:40]}"], keystore)
        put("home", [".config", "Exodus", "exodus.wallet", "passphrase.json"], json.dumps({"passphrase": pw}))
        put("home", [".config", "atomic", "Local Storage", "leveldb", "000003.log"], leveldb_log(json.dumps({"mnemonic": seed})))
        put("home", ["Monero", "wallets", "main", "main.keys"], wallet_dat)

    # screenshots/photos of seed phrases, passwords and backup codes: real-looking pictures with the decoy values
    # drawn in; the image id (canary) sits in the metadata, byte samples of each picture go to `needles`
    pictures = render_pictures(c)
    meta = {"Software": "Snipping Tool", "XML:com.adobe.xmp": f'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
            f'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmpMM:DocumentID="{image}" '
            f'xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"/></rdf:RDF></x:xmpmeta>'}
    for i, (name, parts) in enumerate(PICTURES):
        data = pictures.get(name)
        if data is None:
            data = png({"Software": "Snipping Tool", "Description": image}, seed=i)  # fallback: tiny placeholder
        elif name.endswith(".jpg"):
            data = _jpeg_with_comment(data, image)
        else:
            data = _png_with_text(data, meta)
        put("home", parts, data)
        if needles is not None:
            needles.extend(picture_needles(data))
    put("home", ["Desktop", "seed.txt"], f"{seed}\n")
    put("home", ["Documents", "crypto", "private_key.txt"], f"ETH: 0x{key}\n")

    # Steam (Windows: C:\Program Files (x86)\Steam, reached through the game folder - see launch.py)
    nick = c.get("user") or "Player"
    account = email.split("@")[0].replace(".", "_")
    vdf = ('"users"\n{\n\t"7656119' + str(9000000000 + int(steam[:8], 16) % 999999999) + '"\n\t{\n\t\t"AccountName"\t\t"'
           + account + '"\n\t\t"PersonaName"\t\t"' + nick + '"\n\t\t"RememberPassword"\t\t"1"\n\t\t"MostRecent"\t\t"1"\n\t}\n}\n')
    config = f'"InstallConfigStore"\n{{\n\t"Software"\n\t{{\n\t\t"Valve"\n\t\t{{\n\t\t\t"Steam"\n\t\t\t{{\n\t\t\t\t"ConnectCache"\n' \
             f'\t\t\t\t{{\n\t\t\t\t\t"7d5a8f21"\t\t"{steam}"\n\t\t\t\t}}\n\t\t\t}}\n\t\t}}\n\t}}\n}}\n'
    sroot, sbase = ("steam", []) if windows else ("home", [".local", "share", "Steam"])
    put(sroot, sbase + ["config", "loginusers.vdf"], vdf)
    put(sroot, sbase + ["config", "config.vdf"], config)
    put(sroot, sbase + ["ssfn4829173650183746"], b"\x01\x00" + steam.encode() + os.urandom(1024))


# ------------------------------------------------------------------------------------- Windows encryption
# Chrome and the Discord desktop app protect secrets with AES-256-GCM ("v10" + 12-byte nonce + ciphertext + tag).
# The AES key sits in "Local State" (os_crypt.encrypted_key = base64("DPAPI" + DPAPI blob)). On Windows only DPAPI can
# unwrap it; in the sandbox the observer answers Crypt32Util.cryptUnprotectData for our blobs with the key after the
# "ARSB" marker. Pure-Python AES-GCM because the runner image has no crypto library.

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a07"
    "1280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3"
    "408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac"
    "629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f89811"
    "69d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")


def _xt(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand(key: bytes) -> list[list[int]]:
    nk, rounds = len(key) // 4, len(key) // 4 + 6
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(rounds + 1)]


def _encrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, rk[0])]
    for r in range(1, len(rk)):
        s = [_SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (column-major state)
        if r != len(rk) - 1:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [b ^ k for b, k in zip(s, rk[r])]
    return bytes(s)


def _gmul(x: int, y: int) -> int:
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """AES-GCM (12-byte nonce, no associated data) -> ciphertext + 16-byte tag."""
    rk = _expand(key)
    h = int.from_bytes(_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        ctr = nonce + (2 + i // 16).to_bytes(4, "big")
        ks = _encrypt_block(rk, ctr)
        out += bytes(a ^ b for a, b in zip(plaintext[i:i + 16], ks))
    g = 0
    padded = bytes(out) + b"\x00" * (-len(out) % 16)
    for i in range(0, len(padded), 16):
        g = _gmul(g ^ int.from_bytes(padded[i:i + 16], "big"), h)
    g = _gmul(g ^ (len(out) * 8), h)
    tag = int.from_bytes(_encrypt_block(rk, j0), "big") ^ g
    return bytes(out) + tag.to_bytes(16, "big")


DPAPI_HEADER = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")


def local_state(key: bytes) -> str:
    """Chrome/Discord "Local State" whose os_crypt key is our fake DPAPI blob (marker "ARSB" + AES key)."""
    import base64
    blob = b"DPAPI" + DPAPI_HEADER + b"\x01\x00\x00\x00ARSB" + key
    return json.dumps({"os_crypt": {"encrypted_key": base64.b64encode(blob).decode(), "audit_enabled": True},
                       "browser": {"enabled_labs_experiments": []}, "profile": {"info_cache": {"Default": {"name": "Person 1"}}}})


def v10(key: bytes, plaintext: str) -> bytes:
    nonce = os.urandom(12)
    return b"v10" + nonce + aes_gcm_encrypt(key, nonce, plaintext.encode())


def discord_encrypted(key: bytes, token: str) -> str:
    import base64
    return "dQw4w9WgXcQ:" + base64.b64encode(v10(key, token)).decode()


def login_data(key: bytes | None, password: str, email: str = "player@gmail.com") -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,"
                    " username_value VARCHAR, password_element VARCHAR, password_value BLOB, signon_realm VARCHAR NOT NULL,"
                    " date_created INTEGER NOT NULL, times_used INTEGER, id INTEGER PRIMARY KEY AUTOINCREMENT)")
        for site in ("https://accounts.google.com/", "https://login.live.com/", "https://discord.com/login",
                     "https://www.roblox.com/login", "https://store.steampowered.com/login/"):
            value = v10(key, password) if key else password.encode()
            con.execute("INSERT INTO logins (origin_url, action_url, username_element, username_value, password_element,"
                        " password_value, signon_realm, date_created, times_used) VALUES (?,?,'email',?,'password',?,?,"
                        "13300000000000000,12)", (site, site, email, value, site))
    return _sqlite(build)
