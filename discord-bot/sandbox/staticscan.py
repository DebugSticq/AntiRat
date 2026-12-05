"""Static look at a mod jar (runs on the host, never executes anything): camouflage and hidden content.

- packages that imitate Minecraft/Fabric/other libraries (net.fabric.* instead of net.fabricmc.*)
- known obfuscators, invalid/odd class names, randomly generated class names
- crypto-miner strings, executables (EXE/DLL/ELF/Mach-O) hidden in the jar

Reads at most a bounded number of bytes, so a hostile jar (zip bomb, millions of entries) cannot hurt the host.
"""
from __future__ import annotations

import json
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

MAX_CLASSES = 6000
MAX_CLASS_BYTES = 2 * 1024 * 1024
MAX_TOTAL = 96 * 1024 * 1024

# package prefixes mods must not ship themselves, and the ones look-alikes imitate
FRAMEWORK = ["net/minecraft/", "com/mojang/"]
KNOWN = ["net/fabricmc", "net/minecraft", "com/mojang", "org/spongepowered", "org/quiltmc", "org/lwjgl", "com/google",
         "org/apache", "io/netty", "net/minecraftforge", "net/neoforged", "org/slf4j", "com/sun", "org/objectweb",
         "it/unimi", "com/discord", "net/java", "org/json", "kotlin/jvm", "com/terraformersmc", "me/shedaniel"]
OBFUSCATORS = {
    "Allatori": re.compile(r"allatori", re.I),
    "Stringer": re.compile(r"stringer(java)?obfuscator|com/licel/stringer", re.I),
    "Zelix KlassMaster": re.compile(r"zelix|^ZKM\d", re.I),
    "Skidfuscator": re.compile(r"skidfuscator", re.I),
    "Paramorphism": re.compile(r"paramorphism", re.I),
    "Radon": re.compile(r"ItzSomebody|radon[ -]obfuscator", re.I),
    "Caesium": re.compile(r"caesium[ -]?obf", re.I),
    "Bozar": re.compile(r"bozar", re.I),
    "qProtect": re.compile(r"qprotect|mdma\.dev", re.I),
    "Branchlock": re.compile(r"branchlock", re.I),
    "Binscure": re.compile(r"binscure", re.I),
    "superblaubeere27": re.compile(r"superblaubeere", re.I),
    "Scuti": re.compile(r"scuti[ -]?obf", re.I),
}
MINER = re.compile(r"(stratum\+(tcp|ssl|tls)://|xmrig|randomx|cryptonight|mining\.(subscribe|authorize|submit)|"
                   r"--donate-level|nicehash|moneroocean|supportxmr|c3pool|unmineable|nanopool|2miners|hashvault|"
                   r"herominers|minexmr|ethermine)", re.I)
URLISH = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b|\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
RESERVED = {"con", "aux", "nul", "prn", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
KEYWORDS = {"if", "do", "for", "int", "new", "try", "case", "else", "enum", "goto", "void", "byte", "char", "long",
            "this", "null", "true", "false", "class", "while", "break", "const", "final", "super", "throw", "static"}
VOWELS = set("aeiouyAEIOUY")


def _utf8_constants(data: bytes) -> list[str]:
    """String constants of a class file (constant pool UTF8 entries); empty on anything malformed."""
    out: list[str] = []
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return out
    try:
        count = struct.unpack(">H", data[8:10])[0]
        i, pos = 1, 10
        while i < count:
            tag = data[pos]
            if tag == 1:
                n = struct.unpack(">H", data[pos + 1:pos + 3])[0]
                out.append(data[pos + 3:pos + 3 + n].decode("utf-8", "replace"))
                pos += 3 + n
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                pos += 5
            elif tag in (5, 6):
                pos += 9
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                pos += 3
            elif tag == 15:
                pos += 4
            else:
                break
            i += 1
    except (IndexError, struct.error):
        pass
    return out


def _distance(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) >= limit:
        return limit
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return min(prev[-1], limit)


def lookalike(package: str) -> str | None:
    """'net/fabric/x' -> 'net/fabricmc' (a package imitating a well-known one), else None."""
    parts = package.split("/")
    if len(parts) < 2:
        return None
    head = "/".join(parts[:2])
    if any(head == k or package.startswith(k + "/") for k in KNOWN):
        return None
    for k in KNOWN:
        if parts[0] == k.split("/")[0] and 0 < _distance(head, k) <= 2 and len(parts[1]) >= 4:
            return k
    return None


def _random_name(name: str) -> bool:
    if len(name) < 5 or not name.isalpha():
        return False
    if name[0].islower() and len(name) >= 6:
        return True  # Java class names start upper-case; generators often do not
    for word in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name):
        if word.isupper():
            continue  # acronyms (HTTP, URL)
        low = word.lower()
        if len(low) >= 6 and not any(c in "aeiou" for c in low):
            return True
        run = best = 0
        for c in low:
            run = 0 if c in "aeiouy" else run + 1
            best = max(best, run)
        if best >= 5:
            return True
    return False


def _odd_name(simple: str) -> str | None:
    base = simple.split("$")[0]
    if base.lower() in RESERVED:
        return "Windows reserved name"
    if base in KEYWORDS:
        return "Java keyword"
    if any(ord(c) > 0x7e or c in "​‌‍﻿" for c in simple):
        return "invisible/non-ASCII characters"
    if len(simple) > 100:
        return "very long name"
    if len(base) >= 6 and set(base) <= set("Il1"):
        return "only I/l/1"
    return None


NATIVE_EXT = (".dll", ".so", ".dylib", ".jnilib")


def _executable(head: bytes) -> str | None:
    if head[:2] == b"MZ" and len(head) >= 0x40:
        off = struct.unpack("<I", head[0x3C:0x40])[0]
        if off + 24 <= len(head) and head[off:off + 4] == b"PE\x00\x00":
            dll = struct.unpack("<H", head[off + 22:off + 24])[0] & 0x2000
            return "Windows DLL" if dll else "Windows program"
        return "DOS/Windows program"
    if head[:4] == b"\x7fELF":
        return "Linux program" if head[16:17] == b"\x02" else "Linux library"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macOS program/library"
    return None


def scan(jar: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"classes": 0, "mimicry": [], "frameworkPackages": [], "obfuscators": [], "oddNames": [],
                           "randomNames": {"ratio": 0.0, "examples": []}, "minerStrings": [], "executables": []}
    try:
        z = zipfile.ZipFile(jar)
    except (OSError, zipfile.BadZipFile, ValueError):
        res["error"] = "not a readable jar"
        return res
    total, mod_id = 0, ""
    packages: dict[str, int] = {}
    names: list[str] = []
    obf: set[str] = set()
    miner: set[str] = set()
    urls: set[str] = set()
    with z:
        infos = z.infolist()
        try:
            meta = json.loads(z.read("fabric.mod.json")[:256 * 1024].decode("utf-8", "replace")) if "fabric.mod.json" in z.namelist() else {}
            mod_id = str(meta.get("id", "")) if isinstance(meta, dict) else ""
        except (ValueError, KeyError, zipfile.BadZipFile, RuntimeError, OSError):
            pass
        for info in infos:
            name = info.filename
            if name.startswith("META-INF/") and name.endswith(".MF") and info.file_size < 64 * 1024:
                try:
                    text = z.read(info).decode("utf-8", "replace")
                    for label, rx in OBFUSCATORS.items():
                        if rx.search(text):
                            obf.add(label)
                except Exception:
                    pass
            if name.endswith(".class"):
                if res["classes"] >= MAX_CLASSES:
                    continue
                res["classes"] += 1
                cls = name[:-6]
                if cls.startswith("META-INF/versions/"):
                    cls = cls.split("/", 3)[-1]
                pkg, _, simple = cls.rpartition("/")
                packages[pkg] = packages.get(pkg, 0) + 1
                names.append(simple)
                odd = _odd_name(simple)
                if odd and len(res["oddNames"]) < 15:
                    res["oddNames"].append({"class": cls.replace("/", "."), "why": odd})
                if info.file_size > MAX_CLASS_BYTES or total > MAX_TOTAL:
                    continue
                try:
                    data = z.read(info)
                except Exception:
                    continue
                total += len(data)
                for const in _utf8_constants(data):
                    if ("://" in const or URLISH.search(const)) and len(urls) < 400:
                        urls.add(const[:400])
                    if len(const) > 3:
                        for label, rx in OBFUSCATORS.items():
                            if label not in obf and rx.search(const):
                                obf.add(label)
                        m = MINER.search(const)
                        if m and len(miner) < 15:
                            miner.add(m.group(0).lower())
            elif not name.endswith("/") and info.file_size >= 64 and len(res["executables"]) < 10:
                try:
                    with z.open(info) as f:
                        head = f.read(4096)
                except Exception:
                    continue
                kind = _executable(head)
                if kind and not name.startswith("META-INF/jars/"):
                    # a native library with the right extension is normal (LWJGL, JNA, voice chat); a program, or
                    # anything executable disguised as another file type, is not
                    native = name.lower().endswith(NATIVE_EXT) and ("library" in kind or "DLL" in kind or "macOS" in kind)
                    res["executables"].append({"file": name, "kind": kind, "bytes": info.file_size, "native": native})
    for pkg, n in sorted(packages.items()):
        p = pkg + "/"
        if any(p.startswith(f) for f in FRAMEWORK):
            res["frameworkPackages"].append({"package": pkg.replace("/", "."), "classes": n})
        elif p.startswith("net/fabricmc/") and not mod_id.startswith("fabric"):
            res["frameworkPackages"].append({"package": pkg.replace("/", "."), "classes": n})
        else:
            like = lookalike(pkg)
            if like:
                res["mimicry"].append({"package": pkg.replace("/", "."), "imitates": like.replace("/", ".")})
    simple = [n.split("$")[0] for n in names if "$" not in n or n.split("$")[0]]
    if len(simple) >= 5:
        rnd = [n for n in simple if _random_name(n)]
        res["randomNames"] = {"ratio": round(len(rnd) / len(simple), 2), "examples": sorted(set(rnd))[:8]}
    res["obfuscators"] = sorted(obf)
    res["minerStrings"] = sorted(miner)
    res["mimicry"] = res["mimicry"][:15]
    res["frameworkPackages"] = res["frameworkPackages"][:15]
    res["modId"] = mod_id
    res["urls"] = sorted(urls)[:400]
    return res


def findings(s: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(suspicious reasons, notes) from a scan result."""
    sus, notes = [], []
    if s.get("mimicry"):
        m = s["mimicry"][0]
        sus.append(f"hides its code in packages that imitate {m['imitates']} ({m['package']})")
    if s.get("frameworkPackages"):
        sus.append("ships its own classes in Minecraft/Fabric packages (" + s["frameworkPackages"][0]["package"] + ")")
    if s.get("minerStrings"):
        sus.append("contains crypto-miner strings (" + ", ".join(s["minerStrings"][:4]) + ")")
    progs = [e for e in s.get("executables", []) if not e.get("native")]
    if progs:
        names = sorted({f"{e['file'].rsplit('/', 1)[-1]} ({e['kind']})" for e in progs})
        sus.append("contains a hidden program: " + ", ".join(names[:3]))
    natives = sorted({e["file"].rsplit("/", 1)[-1] for e in s.get("executables", []) if e.get("native")})
    if natives:
        notes.append("ships native libraries (" + ", ".join(natives[:3]) + ")")
    if s.get("obfuscators"):
        notes.append("obfuscated with " + ", ".join(s["obfuscators"]))
    if s.get("oddNames"):
        notes.append("odd class names (" + s["oddNames"][0]["why"] + ")")
    rnd = s.get("randomNames") or {}
    if rnd.get("ratio", 0) >= 0.5:
        notes.append(f"{int(rnd['ratio'] * 100)}% of the class names look randomly generated")
    return sus, notes


# ------------------------------------------------------------------------------------- code fingerprint (families)
LIBRARY_PREFIXES = ("com/google/", "org/apache/", "kotlin/", "kotlinx/", "okhttp3/", "okio/", "org/json/", "org/slf4j/",
                    "net/fabricmc/", "org/spongepowered/", "org/objectweb/", "it/unimi/", "io/netty/", "org/lwjgl/",
                    "com/fasterxml/", "org/yaml/", "javax/", "org/jetbrains/", "me/shedaniel/", "dev/isxander/",
                    "com/terraformersmc/", "io/github/prospector/", "org/intellij/", "com/electronwill/", "org/ow2/",
                    "META-INF/")
EXTERNAL = ("java/", "javax/", "sun/", "com/sun/", "jdk/", "net/minecraft/", "com/mojang/", "com/sun/jna/",
            "okhttp3/", "org/apache/http")


def _constant_pool(data: bytes) -> list[Any]:
    """Constant pool as a list (index = constant index): ('utf8', s) / ('class', i) / ('str', i) / ('ref', cls, nat) /
    ('nat', name, desc) / None. Empty on anything malformed."""
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return []
    try:
        count = struct.unpack(">H", data[8:10])[0]
        pool: list[Any] = [None] * count
        i, pos = 1, 10
        while i < count:
            tag = data[pos]
            if tag == 1:
                n = struct.unpack(">H", data[pos + 1:pos + 3])[0]
                pool[i] = ("utf8", data[pos + 3:pos + 3 + n].decode("utf-8", "replace"))
                pos += 3 + n
            elif tag == 7:
                pool[i] = ("class", struct.unpack(">H", data[pos + 1:pos + 3])[0])
                pos += 3
            elif tag == 8:
                pool[i] = ("str", struct.unpack(">H", data[pos + 1:pos + 3])[0])
                pos += 3
            elif tag in (9, 10, 11):
                pool[i] = ("ref",) + struct.unpack(">HH", data[pos + 1:pos + 5])
                pos += 5
            elif tag == 12:
                pool[i] = ("nat",) + struct.unpack(">HH", data[pos + 1:pos + 5])
                pos += 5
            elif tag in (3, 4, 17, 18):
                pos += 5
            elif tag in (5, 6):
                pos += 9
                i += 1
            elif tag in (16, 19, 20):
                pos += 3
            elif tag == 15:
                pos += 4
            else:
                return []
            i += 1
        return pool
    except (IndexError, struct.error):
        return []


def _class_features(data: bytes) -> set[str]:
    pool = _constant_pool(data)
    utf = lambda i: pool[i][1] if 0 < i < len(pool) and pool[i] and pool[i][0] == "utf8" else ""
    out: set[str] = set()
    for e in pool:
        if not e:
            continue
        if e[0] == "ref":
            cls_e = pool[e[1]] if 0 < e[1] < len(pool) else None
            nat = pool[e[2]] if 0 < e[2] < len(pool) else None
            owner = utf(cls_e[1]) if cls_e and cls_e[0] == "class" else ""
            if nat and nat[0] == "nat" and owner.startswith(EXTERNAL):
                out.add("api:" + owner + "." + utf(nat[1]))
        elif e[0] == "str":
            s = utf(e[1])
            if 6 <= len(s) <= 160 and not s.isdigit():
                out.add("str:" + s)
    return out


def fingerprint(jar: Path, limit: int = 6000) -> list[str]:
    """Renaming/repacking-resistant features of the mod's own code (shaded libraries excluded), as short hashes."""
    feats: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(jar) as z:
            for info in z.infolist():
                n = info.filename
                if not n.endswith(".class") or n.startswith(LIBRARY_PREFIXES) or info.file_size > MAX_CLASS_BYTES:
                    continue
                total += info.file_size
                if total > MAX_TOTAL:
                    break
                try:
                    feats |= _class_features(z.read(info))
                except Exception:
                    continue
                if len(feats) > limit * 3:
                    break
    except (OSError, zipfile.BadZipFile, ValueError):
        return []
    import hashlib
    return sorted({hashlib.sha1(f.encode()).hexdigest()[:10] for f in feats})[:limit]


def similarity(a: list[str] | set[str], b: list[str] | set[str]) -> float:
    """Overlap of two fingerprints: |A∩B| / |A∪B| (Jaccard)."""
    sa, sb = set(a), set(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)
