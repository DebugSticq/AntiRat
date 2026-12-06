"""Animated demo for the README: a clean mod, a rat that fills the risk bar, then the sandbox result.

Usage:  python make_demo.py [output.gif]
Default output: docs/antirat-demo.gif in the repository (uses the bot's card renderer and fonts).
"""
import io
import sys
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from antiratbot import cards  # noqa: E402

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent.parent / "docs" / "antirat-demo.gif"
GREEN, YELLOW, RED, GREY = 0x43B560, 0xF0BE28, 0xD63031, 0x8A8F98
ICON = (HERE / "emojis" / "ar_jar.png").read_bytes() if (HERE / "emojis" / "ar_jar.png").is_file() else None


def frame(**kw) -> Image.Image:
    return Image.open(io.BytesIO(cards.result_card(icon=ICON, **kw))).convert("RGB")


frames: list[tuple[Image.Image, int]] = []
# 1. a normal mod
frames.append((frame(kind="Scan", title="Sodium Extra", subtitle="v0.6 · Fabric · MC 26.3", verdict="Clean",
                     colour=GREEN, score=0, cap=30, score_text="0 pts · threshold 10",
                     chips=["on Modrinth"]), 2200))
# 2. a rat: the risk bar fills up
for i, s in enumerate((0, 3, 6, 9, 12, 15, 18, 21, 24, 26)):
    colour = GREEN if s < 10 else YELLOW if s < 20 else RED
    verdict = "Scanning" if i < 9 else "Known rat"
    frames.append((frame(kind="Scan", title="FreeSkyblockMoney", subtitle="v2.1 · Fabric · MC 26.3", verdict=verdict,
                         colour=colour if i < 9 else RED, score=s, cap=30, score_text=f"{s} pts · threshold 10",
                         chips=[] if i < 9 else ["2 webhooks", "not on Modrinth"]), 120 if i < 9 else 2600))
# 3. the sandbox: counters go up, then the verdict
for i, n in enumerate((0, 1, 2, 3)):
    last = i == 3
    frames.append((frame(kind="Sandbox", title="FreeSkyblockMoney", subtitle="isolated game · no internet · decoy accounts",
                         verdict="Malicious behaviour" if last else "Running", colour=RED if last else GREY,
                         chips=["token stolen"] if last else [],
                         stats=[("data sent", str(n)), ("hosts", str(n + (1 if n else 0))),
                                ("files read", str(n * 4)), ("programs", "0")]), 3200 if last else 450))

OUT.parent.mkdir(parents=True, exist_ok=True)
first, rest = frames[0][0], [f for f, _ in frames[1:]]
first.save(OUT, save_all=True, append_images=rest, duration=[d for _, d in frames], loop=0, optimize=True)
print(f"{OUT} ({OUT.stat().st_size // 1024} KB, {len(frames)} frames)")
