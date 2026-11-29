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


def chrome_cookies(cookie: str) -> bytes:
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
        con.executemany("INSERT INTO cookies VALUES (?,?,'',?,?,?,'/',?,1,1,?,1,1,1,0,2,443,?)",
                        [(t, h, n, v, b"v10" + v.encode(), t + 10**15, t, t) for h, n, v in rows])
    return _sqlite(build)


def chrome_web_data(email: str, card: str) -> bytes:
    def build(con: sqlite3.Connection) -> None:
        con.execute("CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER,"
                    " date_last_used INTEGER, count INTEGER)")
        con.executemany("INSERT INTO autofill VALUES (?,?,?,1700000000,1730000000,4)",
                        [("email", email, email.lower()), ("name", "Max Player", "max player"), ("username", "Player", "player")])
        con.execute("CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER,"
                    " expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER, origin VARCHAR)")
        con.execute("INSERT INTO credit_cards VALUES (?,?,?,?,?,1730000000,'')",
                    (str(uuid.uuid4()), "Max Player", 9, 2029, b"v10" + card.encode()))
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


def build(put: Put, c: dict[str, str], windows: bool) -> None:
    """put(root, parts, data) with root one of: roaming, local, home (Windows) / home (Linux) / steam."""
    cookie, card, key, image, steam = c["cookie"], c["card"], c["walletkey"], c["image"], c["steam"]
    seed, pw = c["seed"], c["password"]
    email = "player.sandbox@gmail.com"
    cookies, webdata, history = chrome_cookies(cookie), chrome_web_data(email, card), chrome_history()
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

    # "screenshots" of seed phrases and passwords
    meta = {"Title": "Wallet backup", "Software": "Snipping Tool", "Comment": f"seed: {seed}", "Description": image}
    for i, parts in enumerate([["Pictures", "seed_phrase.png"], ["Pictures", "Screenshots", "Screenshot 2026-03-14 211502.png"],
                               ["Desktop", "wallet_backup.png"], ["Desktop", "passwords.jpg"], ["Documents", "recovery_codes.png"],
                               ["OneDrive", "Pictures", "metamask_seed.png"]]):
        put("home", parts, png(meta, seed=i))
    put("home", ["Desktop", "seed.txt"], f"{seed}\n")
    put("home", ["Documents", "crypto", "private_key.txt"], f"ETH: 0x{key}\n")

    # Steam (Windows: C:\Program Files (x86)\Steam, reached through the game folder - see launch.py)
    vdf = ('"users"\n{\n\t"76561199000000001"\n\t{\n\t\t"AccountName"\t\t"player_sandbox"\n\t\t"PersonaName"\t\t"Player"\n'
           '\t\t"RememberPassword"\t\t"1"\n\t\t"MostRecent"\t\t"1"\n\t}\n}\n')
    config = f'"InstallConfigStore"\n{{\n\t"Software"\n\t{{\n\t\t"Valve"\n\t\t{{\n\t\t\t"Steam"\n\t\t\t{{\n\t\t\t\t"ConnectCache"\n' \
             f'\t\t\t\t{{\n\t\t\t\t\t"7d5a8f21"\t\t"{steam}"\n\t\t\t\t}}\n\t\t\t}}\n\t\t}}\n\t}}\n}}\n'
    sroot, sbase = ("steam", []) if windows else ("home", [".local", "share", "Steam"])
    put(sroot, sbase + ["config", "loginusers.vdf"], vdf)
    put(sroot, sbase + ["config", "config.vdf"], config)
    put(sroot, sbase + ["ssfn4829173650183746"], b"\x01\x00" + steam.encode() + os.urandom(1024))
