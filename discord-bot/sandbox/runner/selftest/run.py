"""Builds and runs the observer self-test: a fake mod class that hits every hook, checked against the event log.

    python3 run.py <asm.jar> <observe.jar>
"""
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    asm, agent = sys.argv[1], sys.argv[2]
    work = Path(tempfile.mkdtemp(prefix="observe-test-"))
    (work / "c").mkdir()
    (work / "m").mkdir()
    subprocess.run(["javac", "-nowarn", "-d", str(work / "c"), str(HERE / "Rat.java"), str(HERE / "Crypt32Util.java")], check=True)
    subprocess.run(["javac", "-nowarn", "-d", str(work / "m"), str(HERE / "Stage2.java")], check=True)
    home = work / "home"
    (home / "win" / "AppData" / "Roaming" / "discord" / "Local Storage" / "leveldb").mkdir(parents=True)
    (home / "win" / "AppData" / "Roaming" / "discord" / "Local Storage" / "leveldb" / "000005.ldb").write_text("decoy")
    key = os.urandom(32)
    (work / "key").write_bytes(key)
    events = work / "events.jsonl"
    out = subprocess.run(["java", f"-javaagent:{agent}", f"-Dantirat.sb.events={events}", f"-Dantirat.sb.keyfile={work / 'key'}",
                          f"-Duser.home={home}", "-cp", f"{asm}:{work / 'c'}", "com.evil.Rat", str(work / "m")],
                         capture_output=True, text=True, timeout=120)
    print(out.stdout)
    lines = events.read_text().splitlines()
    evs = [json.loads(l) for l in lines]
    types = {e["type"] for e in evs}
    problems = []
    for want in ("start", "delay", "env", "probe", "exec", "stage2", "loader", "dpapi", "clipboard", "end"):
        if want not in types:
            problems.append(f"no '{want}' event")
    if "virtual elapsed s=900" not in out.stdout:
        problems.append("clock skew not applied")
    for want, why in (("agent visible=false", "agent arguments visible"), ("sb property=null in props=false", "sandbox properties visible"),
                      ("cores>=16=true", "CPU cores not spoofed"), ("linux env=false", "Linux environment visible"),
                      ("dockerenv=false pipe=true", "container files / Discord pipe"), ("cgroup=0::/", "cgroup not faked"),
                      ("clipboard=true", "clipboard not emulated")):
        if want not in out.stdout:
            problems.append(why)
    if "dpapi=[7, 7, 7]" not in out.stdout:
        problems.append("DPAPI emulation not applied")
    if "trailing listFiles=1" not in out.stdout:
        problems.append("backslash path not normalised")
    if "os=Windows 10" not in out.stdout:
        problems.append("Windows emulation not applied")
    if (work / "key").exists():
        problems.append("key file not deleted")
    prev = ""
    for i, line in enumerate(lines):
        core, _, rest = line.rpartition(',"h":"')
        want = hmac.new(key, (prev + core).encode(), hashlib.sha256).hexdigest()[:32]
        if rest[:32] != want or evs[i].get("n") != i:
            problems.append(f"bad chain at line {i}")
            break
        prev = want
    if problems:
        print("OBSERVER SELF-TEST FAILED:", "; ".join(problems), file=sys.stderr)
        print(out.stderr[-2000:], file=sys.stderr)
        return 1
    print(f"observer self-test ok ({len(lines)} events)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
