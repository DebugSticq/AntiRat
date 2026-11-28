#!/usr/bin/env python3
"""Adds the SHA-256 hashes from a confirmed mod report to the rules file and bumps its version.

Usage: add_reported_hashes.py <rules.txt> <issue-number>   (issue body on stdin)
Only 64-character hex values on lines that mention SHA-256 are taken; everything else in the
(untrusted) issue text is ignored. Prints the number of new hashes.
"""
import re
import sys

HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")


def main() -> None:
    path, issue = sys.argv[1], int(sys.argv[2])
    body = sys.stdin.read()
    found = []
    for line in body.splitlines():
        if re.search(r"sha-?256", line, re.I):
            for h in HEX.findall(line):
                h = h.lower()
                if h not in found:
                    found.append(h)

    lines = open(path, encoding="utf-8").read().splitlines()
    known = {l.split("|")[1].strip().lower() for l in lines if l.startswith("hash|") and l.count("|") >= 1}
    new = [h for h in found if h not in known]
    if new:
        for i, l in enumerate(lines):
            if l.startswith("version|"):
                lines[i] = "version|%d" % (int(l.split("|")[1]) + 1)
                break
        else:
            raise SystemExit("rules file has no version line")
        if not any(l.startswith("hash|") for l in lines):
            lines += ["", "# Jars confirmed as rats in mod reports (added by the rules-update workflow)."]
        lines += ["hash|%s|confirmed in issue #%d" % (h, issue) for h in new]
        # A confirmed rat is never "reviewed" any more (the mod also ignores such entries)
        lines = [l for l in lines if not (l.startswith("trust|") and l.split("|")[1].strip().lower() in new)]
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print(len(new))


if __name__ == "__main__":
    main()
