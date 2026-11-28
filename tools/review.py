#!/usr/bin/env python3
"""Maintains the "reviewed by AntiRat" allowlist (trust| entries) in src/main/rules/rules.txt.

  review.py trust  <rules.txt> <issue-number>                 issue body on stdin; adds the SHA-256s as reviewed
  review.py revoke <rules.txt> <issue-number>                 issue body on stdin; removes them from the allowlist
  review.py auto   <rules.txt> <trusted-devs.txt> <antirat.jar> <workdir>
                   (files already handled are remembered by SHA-1 in auto-review-seen.txt next to the rules)
                                                             reviews new releases of trusted developers' Modrinth projects

Only exact files (SHA-256) are ever trusted. The issue text is untrusted input: only 64-character hex
values on lines that mention SHA-256 are used, and the mod id / version written into the rules are taken
from Modrinth when the file is published there (otherwise from the issue, reduced to safe characters).
Prints a short summary line; the last line is the number of changed entries.
"""
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
HEX40 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
SAFE_ID = re.compile(r"[^a-z0-9_.\-]")
SAFE_VERSION = re.compile(r"[^A-Za-z0-9+._\-]")
UA = {"User-Agent": "DebugSticq/AntiRat review workflow (github.com/DebugSticq/AntiRat)"}
MAX_AUTO_FILES = 25          # per run, so a huge project cannot keep the workflow busy forever
MAX_FILE_BYTES = 64 << 20    # never download more than 64 MB per file
THRESHOLD = 10               # same as the scanner's "suspicious" threshold


# ---------------- rules file ----------------

def load(path):
    return open(path, encoding="utf-8").read().splitlines()


def save(path, lines):
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")


def bump(lines):
    for i, l in enumerate(lines):
        if l.startswith("version|"):
            lines[i] = "version|%d" % (int(l.split("|")[1]) + 1)
            return
    raise SystemExit("rules file has no version line")


def entries(lines, kind):
    return {l.split("|")[1].strip().lower() for l in lines if l.startswith(kind + "|") and l.count("|") >= 1}


def add_trust(lines, new):
    """new: list of (sha256, mod_id, version, note)."""
    if not any(l.startswith("trust|") for l in lines):
        lines += ["", "# Files reviewed by the AntiRat team (added by the rules-update workflow). Exact SHA-256 only."]
    for h, mod, ver, note in new:
        lines.append("trust|%s|%s|%s|%s" % (h, mod, ver, note.replace("|", "/").replace("\n", " ")))


def remove_trust(lines, hashes):
    keep, removed = [], 0
    for l in lines:
        if l.startswith("trust|") and l.split("|")[1].strip().lower() in hashes:
            removed += 1
            continue
        keep.append(l)
    lines[:] = keep
    return removed


# ---------------- issue parsing ----------------

def hashes_from(body, label=r"sha-?256", pattern=HEX):
    found = []
    for line in body.splitlines():
        if re.search(label, line, re.I):
            for h in pattern.findall(line):
                if h.lower() not in found:
                    found.append(h.lower())
    return found


def field(body, name):
    m = re.search(r"\*\*" + re.escape(name) + r":\*\*\s*(.+)", body)
    return m.group(1).strip() if m else ""


def safe_id(s):
    s = SAFE_ID.sub("", s.lower())[:64]
    return s or "unknown"


def safe_version(s):
    return SAFE_VERSION.sub("", s)[:64]


# ---------------- Modrinth ----------------

def http_json(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def download(url, sha512):
    """Downloads a Modrinth CDN file and checks Modrinth's sha512; returns the bytes or None."""
    if not url.startswith("https://cdn.modrinth.com/"):
        return None
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        data = r.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES or hashlib.sha512(data).hexdigest() != sha512:
        return None
    return data


def modrinth_file(sha256, sha1s):
    """(project_slug, version_number) if this exact file is published on Modrinth, else None.

    Modrinth indexes SHA-1/SHA-512 only, so the SHA-1s from the request are looked up and the file is
    downloaded to prove that it really has the requested SHA-256 (a request could pair unrelated hashes).
    """
    for sha1 in sha1s:
        try:
            v = http_json("https://api.modrinth.com/v2/version_file/%s?algorithm=sha1" % sha1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
        for f in v.get("files", []):
            if f.get("hashes", {}).get("sha1") != sha1:
                continue
            data = download(f.get("url", ""), f.get("hashes", {}).get("sha512", ""))
            if data is None or hashlib.sha256(data).hexdigest() != sha256:
                continue
            slug = v.get("project_id", "")
            try:
                slug = http_json("https://api.modrinth.com/v2/project/%s" % urllib.parse.quote(slug)).get("slug", slug)
            except Exception:
                pass
            return slug, v.get("version_number", "")
    return None


# ---------------- commands ----------------

def cmd_trust(path, issue, body):
    lines = load(path)
    blocked = entries(lines, "hash")
    known = entries(lines, "trust")
    today = datetime.date.today().isoformat()
    mod_line = field(body, "Mod")
    m = re.search(r"`([^`]+)`", mod_line)
    issue_mod = safe_id(m.group(1)) if m else "unknown"
    sha1s = hashes_from(body, r"sha-?1\b", HEX40)
    new, skipped = [], []
    for h in hashes_from(body):
        if h in blocked:
            skipped.append(h[:12] + " (on the blocklist)")
            continue
        if h in known:
            skipped.append(h[:12] + " (already reviewed)")
            continue
        mr = modrinth_file(h, sha1s)
        mod, ver = (safe_id(mr[0]), safe_version(mr[1])) if mr else (issue_mod, safe_version(field(body, "Version")))
        source = "Modrinth" if mr else "manual"
        new.append((h, mod, ver, "Reviewed %s, %s (#%d)" % (today, source, issue)))
    if new:
        bump(lines)
        add_trust(lines, new)
        save(path, lines)
    for h, mod, ver, _ in new:
        print("trusted %s %s %s" % (h[:12], mod, ver))
    for s in skipped:
        print("skipped " + s)
    print(len(new))


def cmd_revoke(path, issue, body):
    lines = load(path)
    removed = remove_trust(lines, set(hashes_from(body)))
    if removed:
        bump(lines)
        save(path, lines)
    print(removed)


def scan(jar, files):
    out = subprocess.run(["java", "-cp", jar, "de.antirat.standalone.StandaloneMain", "--json", "--no-modrinth"] + files,
                         capture_output=True, text=True, timeout=600, check=True).stdout
    return {r["sha256"]: r for r in json.loads(out)["results"]}


def cmd_auto(path, devs_path, jar, workdir):
    """Trusted developers: new files of their Modrinth projects are reviewed automatically if the static scan is clean."""
    lines = load(path)
    blocked, known = entries(lines, "hash"), entries(lines, "trust")
    projects = []
    for l in open(devs_path, encoding="utf-8"):
        l = l.split("#", 1)[0].strip()
        if l:
            projects.append(l.split("|")[0].strip())
    os.makedirs(workdir, exist_ok=True)
    seen_path = os.path.join(os.path.dirname(os.path.abspath(path)), "auto-review-seen.txt")
    seen = set()
    if os.path.exists(seen_path):
        seen = {l.split()[0] for l in open(seen_path, encoding="utf-8") if l.strip() and not l.startswith("#")}
    seen_new = []
    todo = []  # (sha512, slug, version, file)
    for slug in projects:
        try:
            versions = http_json("https://api.modrinth.com/v2/project/%s/version" % urllib.parse.quote(slug))[:10]
            info = http_json("https://api.modrinth.com/v2/project/%s" % urllib.parse.quote(slug))
        except Exception as e:
            print("warn %s: %s" % (slug, e))
            continue
        real_slug = info.get("slug", slug)
        for v in versions:
            for f in v.get("files", []):
                if not f.get("filename", "").endswith(".jar") or f.get("size", 0) > MAX_FILE_BYTES:
                    continue
                if f.get("hashes", {}).get("sha1") in seen:
                    continue
                todo.append((f.get("hashes", {}).get("sha512"), real_slug, v.get("version_number", ""), f))
    new, flagged = [], []
    for sha512, slug, ver, f in todo:
        if len(new) + len(flagged) >= MAX_AUTO_FILES:
            break
        data = download(f.get("url", ""), sha512 or "")
        if data is None:
            print("warn %s: download failed or does not match Modrinth's sha512" % f.get("filename"))
            continue
        h = hashlib.sha256(data).hexdigest()
        sha1 = hashlib.sha1(data).hexdigest()
        if h in known or h in blocked or any(n[0] == h for n in new):
            seen_new.append("%s known %s %s" % (sha1, slug, ver))
            continue
        target = os.path.join(workdir, h + ".jar")
        open(target, "wb").write(data)
        res = scan(jar, [target]).get(h)
        if res is None or res.get("error"):
            flagged.append((h, slug, ver, "scan failed"))
            seen_new.append("%s flagged %s %s" % (sha1, slug, ver))
        elif res["score"] >= THRESHOLD or res["blocklisted"]:
            flagged.append((h, slug, ver, "score %d" % res["score"]))
            seen_new.append("%s flagged %s %s" % (sha1, slug, ver))
        else:
            seen_new.append("%s trusted %s %s" % (sha1, slug, ver))
            new.append((h, safe_id(slug), safe_version(ver), "Trusted developer, auto-reviewed %s (Modrinth, score %d)"
                        % (datetime.date.today().isoformat(), res["score"])))
    if new:
        bump(lines)
        add_trust(lines, new)
        save(path, lines)
    if seen_new:
        with open(seen_path, "a", encoding="utf-8") as sf:
            if not seen:
                sf.write("# Modrinth files the trusted-developer review already handled (SHA-1, result, project, version).\n")
            sf.write("\n".join(seen_new) + "\n")
    for h, mod, ver, _ in new:
        print("trusted %s %s %s" % (h[:12], mod, ver))
    # Flagged files are written for the workflow, which opens an issue for a human review
    with open(os.path.join(workdir, "flagged.md"), "w", encoding="utf-8") as fl:
        for h, slug, ver, why in flagged:
            fl.write("- `%s` %s %s - %s\n  SHA-256: `%s`\n" % (h[:12], slug, ver, why, h))
            print("flagged %s %s %s (%s)" % (h[:12], slug, ver, why))
    print(len(new))


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cmd = sys.argv[1]
    if cmd == "trust":
        cmd_trust(sys.argv[2], int(sys.argv[3]), sys.stdin.read())
    elif cmd == "revoke":
        cmd_revoke(sys.argv[2], int(sys.argv[3]), sys.stdin.read())
    elif cmd == "auto":
        cmd_auto(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
