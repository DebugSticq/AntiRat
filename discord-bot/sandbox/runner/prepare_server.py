"""Image build step (own layer, so the big Minecraft download layer stays cached): the vanilla dedicated server
for the optional fake multiplayer join (SANDBOX_MULTIPLAYER=1). Downloads the official server jar to
<out>/server and unpacks its bundled libraries once, so starting it in the sandbox needs no writes there.

    python3 prepare_server.py --mc 26.3 --out /opt/mc
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare import MANIFEST, download, get_json  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mc", default="26.3")
    ap.add_argument("--out", type=Path, default=Path("/opt/mc"))
    a = ap.parse_args()
    try:
        entry = next(v for v in get_json(MANIFEST)["versions"] if v["id"] == a.mc)
        server = get_json(entry["url"])["downloads"]["server"]
        srv = a.out / "server"
        srv.mkdir(parents=True, exist_ok=True)
        download(server["url"], srv / "server.jar", sha1=server["sha1"])
        # the bundler unpacks libraries/ and versions/ next to bundlerRepoDir, then the server prints its help
        subprocess.run(["java", f"-DbundlerRepoDir={srv}", "-jar", str(srv / "server.jar"), "--help"], cwd=srv,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
        for p in [srv, *srv.rglob("*")]:
            p.chmod(0o755 if p.is_dir() else 0o644)
        print("Dedicated server prepared:", ", ".join(sorted(x.name for x in srv.iterdir())))
    except Exception as ex:  # optional: without it the multiplayer join falls back to singleplayer
        print("Dedicated server not prepared:", ex, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
