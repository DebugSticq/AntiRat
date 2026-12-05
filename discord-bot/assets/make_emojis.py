"""Draws the bot's custom emojis as 32x32 pixel art (same style as the AntiRat icon), scaled to 128x128.

Usage:  python make_emojis.py [output folder] [mod icon]
Without arguments it writes to assets/emojis next to this script and uses the mod's icon from the repo.
"""
import sys
from pathlib import Path
from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
N = 32
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "emojis"
ICON = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE.parent.parent / "src" / "main" / "resources" / "assets" / "antirat" / "icon.png"
OUT.mkdir(parents=True, exist_ok=True)

def mask(fn):
    m = Image.new("1", (N, N), 0)
    fn(ImageDraw.Draw(m))
    return m

def shade(c, f):
    return tuple(max(0, min(255, int(v * f))) for v in c) + (255,)

def render(layers, outline=(18, 20, 26)):
    """layers: list of (mask, color). Adds a dark outline, top-left highlight and bottom-right shadow."""
    img = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    px = img.load()
    union = [[False] * N for _ in range(N)]
    for m, col in layers:
        mp = m.load()
        for y in range(N):
            for x in range(N):
                if mp[x, y]:
                    union[y][x] = True
        for y in range(N):
            for x in range(N):
                if not mp[x, y]:
                    continue
                up = y > 0 and mp[x, y - 1]
                left = x > 0 and mp[x - 1, y]
                down = y < N - 1 and mp[x, y + 1]
                right = x < N - 1 and mp[x + 1, y]
                c = col
                if not up or not left:
                    c = shade(col, 1.25)
                elif not down or not right:
                    c = shade(col, 0.72)
                px[x, y] = c if len(c) == 4 else c + (255,)
    for y in range(N):
        for x in range(N):
            if union[y][x]:
                continue
            if any(0 <= x + dx < N and 0 <= y + dy < N and union[y + dy][x + dx]
                   for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1))):
                px[x, y] = outline + (255,)
    return img

def save(name, img):
    img.resize((128, 128), Image.NEAREST).save(OUT / f"{name}.png", optimize=True)

GREEN = (67, 181, 96); RED = (214, 48, 49); YELLOW = (240, 190, 40); BLUE = (64, 140, 230)
GREY = (190, 194, 204); DARK = (52, 58, 70); WHITE = (238, 240, 245); PURPLE = (150, 100, 220)
ORANGE = (235, 130, 40); PINK = (236, 150, 160); TEAL = (40, 180, 170); BROWN = (150, 105, 60)

def shield(d):
    d.polygon([(6, 4), (25, 4), (25, 15), (22, 22), (16, 27), (9, 22), (6, 15)], fill=1)

def check(d, w=3):
    d.line([(10, 15), (14, 19), (21, 10)], fill=1, width=w)

def cross(d, w=3):
    d.line([(10, 9), (21, 20)], fill=1, width=w)
    d.line([(21, 9), (10, 20)], fill=1, width=w)

# safe: green shield + white check
save("ar_safe", render([(mask(shield), GREEN), (mask(check), WHITE)]))
# danger: red shield + white X
save("ar_danger", render([(mask(shield), RED), (mask(cross), WHITE)]))
# warn: yellow triangle + dark "!"
save("ar_warn", render([
    (mask(lambda d: d.polygon([(16, 3), (29, 27), (3, 27)], fill=1)), YELLOW),
    (mask(lambda d: (d.rectangle([15, 10, 17, 19], fill=1), d.rectangle([15, 22, 17, 24], fill=1))), DARK)]))
# scan: magnifying glass
save("ar_scan", render([
    (mask(lambda d: d.line([(19, 19), (27, 27)], fill=1, width=4)), BROWN),
    (mask(lambda d: d.ellipse([3, 3, 21, 21], fill=1)), GREY),
    (mask(lambda d: d.ellipse([7, 7, 17, 17], fill=1)), BLUE)]))
# verified: green badge (8-point rosette) + check
def rosette(d):
    d.regular_polygon((16, 16, 13), 8, rotation=22.5, fill=1)
    d.regular_polygon((16, 16, 13), 8, rotation=0, fill=1)
save("ar_verified", render([(mask(rosette), TEAL), (mask(lambda d: d.line([(10, 16), (14, 20), (22, 11)], fill=1, width=3)), WHITE)]))
# hash: fingerprint-ish "#"
save("ar_hash", render([(mask(lambda d: (d.line([(12, 4), (10, 28)], fill=1, width=3), d.line([(21, 4), (19, 28)], fill=1, width=3),
                                          d.line([(4, 11), (28, 11)], fill=1, width=3), d.line([(4, 20), (28, 20)], fill=1, width=3))), PURPLE)]))
# token: gold key
save("ar_token", render([
    (mask(lambda d: (d.rectangle([14, 14, 28, 17], fill=1), d.rectangle([24, 17, 26, 22], fill=1), d.rectangle([20, 17, 22, 20], fill=1))), YELLOW),
    (mask(lambda d: d.ellipse([3, 9, 15, 21], fill=1)), YELLOW),
    (mask(lambda d: d.ellipse([7, 13, 10, 16], fill=1)), DARK)]))
# webhook: steel hook
save("ar_webhook", render([
    (mask(lambda d: (d.arc([6, 12, 24, 28], 0, 180, fill=1, width=4), d.rectangle([20, 4, 24, 20], fill=1),
                     d.polygon([(6, 20), (10, 20), (8, 14)], fill=1))), GREY),
    (mask(lambda d: d.ellipse([18, 1, 26, 8], fill=1)), DARK)]))
# network: globe
save("ar_network", render([
    (mask(lambda d: d.ellipse([3, 3, 28, 28], fill=1)), BLUE),
    (mask(lambda d: (d.line([(4, 16), (27, 16)], fill=1, width=2), d.line([(16, 4), (16, 27)], fill=1, width=2),
                     d.arc([9, 3, 23, 28], 90, 270, fill=1, width=2), d.arc([9, 3, 23, 28], 270, 90, fill=1, width=2))), TEAL)]))
# file: page with folded corner and lines
save("ar_file", render([
    (mask(lambda d: d.polygon([(7, 3), (19, 3), (25, 9), (25, 28), (7, 28)], fill=1)), WHITE),
    (mask(lambda d: d.polygon([(19, 3), (25, 9), (19, 9)], fill=1)), GREY),
    (mask(lambda d: (d.rectangle([10, 13, 22, 14], fill=1), d.rectangle([10, 17, 22, 18], fill=1), d.rectangle([10, 21, 18, 22], fill=1))), BLUE)]))
# process: terminal window with ">_"
save("ar_process", render([
    (mask(lambda d: d.rectangle([3, 6, 28, 26], fill=1)), DARK),
    (mask(lambda d: d.rectangle([3, 6, 28, 9], fill=1)), GREY),
    (mask(lambda d: (d.line([(7, 13), (11, 17), (7, 21)], fill=1, width=2), d.rectangle([14, 20, 20, 21], fill=1))), GREEN)]))
# sandbox: crate with bars (cage)
save("ar_sandbox", render([
    (mask(lambda d: d.rectangle([4, 6, 27, 27], fill=1)), BROWN),
    (mask(lambda d: [d.rectangle([x, 9, x + 1, 24], fill=1) for x in (8, 13, 18, 23)]), GREY),
    (mask(lambda d: d.rectangle([4, 4, 27, 7], fill=1)), shade(BROWN, 0.8)[:3])]))
# report: red flag
save("ar_report", render([
    (mask(lambda d: d.rectangle([6, 3, 8, 28], fill=1)), GREY),
    (mask(lambda d: d.polygon([(9, 4), (26, 4), (21, 10), (26, 16), (9, 16)], fill=1)), RED)]))
# update: green up arrow in circle
save("ar_update", render([
    (mask(lambda d: d.ellipse([3, 3, 28, 28], fill=1)), GREEN),
    (mask(lambda d: (d.polygon([(16, 7), (24, 16), (19, 16), (19, 24), (13, 24), (13, 16), (8, 16)], fill=1))), WHITE)]))
# queue: hourglass
save("ar_queue", render([
    (mask(lambda d: (d.rectangle([7, 3, 24, 5], fill=1), d.rectangle([7, 26, 24, 28], fill=1))), BROWN),
    (mask(lambda d: (d.polygon([(9, 6), (22, 6), (16, 16)], fill=1), d.polygon([(16, 16), (22, 25), (9, 25)], fill=1))), (170, 210, 235)),
    (mask(lambda d: (d.polygon([(12, 9), (19, 9), (16, 14)], fill=1), d.polygon([(16, 19), (21, 25), (10, 25)], fill=1))), YELLOW)]))
# help: lifebuoy
save("ar_help", render([
    (mask(lambda d: d.ellipse([3, 3, 28, 28], fill=1)), RED),
    (mask(lambda d: (d.pieslice([3, 3, 28, 28], 20, 70, fill=1), d.pieslice([3, 3, 28, 28], 110, 160, fill=1),
                     d.pieslice([3, 3, 28, 28], 200, 250, fill=1), d.pieslice([3, 3, 28, 28], 290, 340, fill=1))), WHITE),
    (mask(lambda d: d.ellipse([10, 10, 21, 21], fill=1)), (54, 57, 63))]))
# lock: padlock (persistence / hidden code)
save("ar_lock", render([
    (mask(lambda d: d.arc([9, 3, 22, 20], 180, 360, fill=1, width=3)), GREY),
    (mask(lambda d: (d.rectangle([9, 9, 11, 14], fill=1), d.rectangle([20, 9, 22, 14], fill=1))), GREY),
    (mask(lambda d: d.rectangle([6, 14, 25, 28], fill=1)), YELLOW),
    (mask(lambda d: (d.rectangle([15, 18, 16, 24], fill=1))), DARK)]))
# rat: small grey rat (known rat families)
save("ar_rat", render([
    (mask(lambda d: d.arc([20, 8, 31, 22], 270, 90, fill=1, width=2)), PINK),
    (mask(lambda d: (d.ellipse([7, 12, 26, 25], fill=1), d.polygon([(2, 19), (10, 13), (10, 24)], fill=1))), GREY),
    (mask(lambda d: d.ellipse([9, 8, 15, 14], fill=1)), PINK),
    (mask(lambda d: d.rectangle([7, 16, 8, 17], fill=1)), DARK)]))

# ---------------------------------------------------------------- set 2 (status, tickets, links, ...)
# online / offline: glowing status dots
save("ar_online", render([(mask(lambda d: d.ellipse([6, 6, 25, 25], fill=1)), GREEN),
                          (mask(lambda d: d.ellipse([10, 10, 15, 15], fill=1)), (170, 240, 180))]))
save("ar_offline", render([(mask(lambda d: d.ellipse([6, 6, 25, 25], fill=1)), RED),
                           (mask(lambda d: d.rectangle([10, 14, 21, 17], fill=1)), WHITE)]))
# link: two chain links
save("ar_link", render([
    (mask(lambda d: d.rounded_rectangle([3, 12, 18, 20], radius=4, outline=1, width=3)), GREY),
    (mask(lambda d: d.rounded_rectangle([13, 12, 28, 20], radius=4, outline=1, width=3)), BLUE)]))
# download: arrow into tray
save("ar_download", render([
    (mask(lambda d: d.polygon([(13, 3), (19, 3), (19, 13), (24, 13), (16, 22), (8, 13), (13, 13)], fill=1)), BLUE),
    (mask(lambda d: (d.rectangle([4, 23, 27, 27], fill=1), d.rectangle([4, 19, 7, 27], fill=1),
                     d.rectangle([24, 19, 27, 27], fill=1))), GREY)]))
# ticket: ticket stub with notches
def ticket(d):
    d.rectangle([3, 9, 28, 22], fill=1)
    d.ellipse([0, 12, 6, 19], fill=0)   # notches cut out
    d.ellipse([25, 12, 31, 19], fill=0)
save("ar_ticket", render([
    (mask(ticket), PURPLE),
    (mask(lambda d: [d.rectangle([20, y, 21, y + 1], fill=1) for y in (11, 14, 17, 20)]), shade(PURPLE, 1.5)[:3])]))
# chat: speech bubble
save("ar_chat", render([
    (mask(lambda d: (d.rounded_rectangle([3, 4, 28, 20], radius=5, fill=1), d.polygon([(8, 19), (14, 19), (7, 27)], fill=1))), BLUE),
    (mask(lambda d: [d.rectangle([x, 11, x + 2, 13], fill=1) for x in (9, 15, 21)]), WHITE)]))
# checkbox on / off
save("ar_check", render([(mask(lambda d: d.rectangle([4, 4, 27, 27], fill=1)), GREEN),
                         (mask(lambda d: d.line([(9, 16), (14, 21), (23, 10)], fill=1, width=3)), WHITE)]))
save("ar_uncheck", render([(mask(lambda d: d.rectangle([4, 4, 27, 27], fill=1)), DARK),
                           (mask(lambda d: d.rectangle([8, 8, 23, 23], fill=1)), (70, 76, 90))]))
# clock
save("ar_clock", render([
    (mask(lambda d: d.ellipse([3, 3, 28, 28], fill=1)), WHITE),
    (mask(lambda d: (d.rectangle([15, 8, 16, 16], fill=1), d.rectangle([16, 15, 22, 16], fill=1))), DARK),
    (mask(lambda d: [d.rectangle([x, y, x + 1, y + 1], fill=1) for x, y in ((15, 5), (15, 25), (5, 15), (25, 15))]), GREY)]))
# server rack
save("ar_server", render([
    (mask(lambda d: [d.rectangle([5, y, 26, y + 6], fill=1) for y in (4, 13, 22)]), DARK),
    (mask(lambda d: [d.rectangle([21, y + 2, 23, y + 4], fill=1) for y in (4, 13, 22)]), GREEN),
    (mask(lambda d: [d.rectangle([8, y + 3, 16, y + 3], fill=1) for y in (4, 13, 22)]), GREY)]))
# bell
save("ar_bell", render([
    (mask(lambda d: (d.pieslice([7, 4, 24, 22], 180, 360, fill=1), d.rectangle([7, 13, 24, 21], fill=1),
                     d.rectangle([4, 21, 27, 24], fill=1))), YELLOW),
    (mask(lambda d: d.ellipse([13, 24, 18, 29], fill=1)), BROWN)]))
# trophy
save("ar_trophy", render([
    (mask(lambda d: (d.rectangle([9, 4, 22, 13], fill=1), d.pieslice([9, 6, 22, 20], 0, 180, fill=1))), YELLOW),
    (mask(lambda d: (d.arc([3, 5, 12, 15], 90, 270, fill=1, width=2), d.arc([19, 5, 28, 15], 270, 90, fill=1, width=2))), YELLOW),
    (mask(lambda d: (d.rectangle([14, 19, 17, 24], fill=1), d.rectangle([9, 24, 22, 27], fill=1))), BROWN)]))
# eye (monitoring)
save("ar_eye", render([
    (mask(lambda d: d.ellipse([2, 9, 29, 22], fill=1)), WHITE),
    (mask(lambda d: d.ellipse([11, 10, 20, 21], fill=1)), BLUE),
    (mask(lambda d: d.ellipse([14, 13, 17, 18], fill=1)), DARK)]))
# radar (antivirus engines)
save("ar_radar", render([
    (mask(lambda d: d.ellipse([3, 3, 28, 28], fill=1)), (30, 60, 45)),
    (mask(lambda d: (d.ellipse([8, 8, 23, 23], outline=1, width=1), d.line([(16, 16), (25, 8)], fill=1, width=2))), GREEN),
    (mask(lambda d: (d.rectangle([20, 18, 21, 19], fill=1), d.rectangle([10, 11, 11, 12], fill=1))), RED)]))
# jar (file / mod)
save("ar_jar", render([
    (mask(lambda d: d.rounded_rectangle([7, 8, 24, 28], radius=4, fill=1)), (150, 200, 230)),
    (mask(lambda d: d.rectangle([9, 4, 22, 8], fill=1)), BROWN),
    (mask(lambda d: d.rectangle([10, 15, 21, 22], fill=1)), WHITE),
    (mask(lambda d: (d.rectangle([12, 17, 19, 17], fill=1), d.rectangle([12, 19, 17, 19], fill=1))), GREY)]))
# code brackets
save("ar_code", render([
    (mask(lambda d: (d.line([(11, 8), (4, 16), (11, 24)], fill=1, width=3), d.line([(20, 8), (27, 16), (20, 24)], fill=1, width=3))), PURPLE),
    (mask(lambda d: d.line([(18, 6), (13, 26)], fill=1, width=2)), GREY)]))

# star (reviewed file)
def star(cx, cy, r_out, r_in):
    import math
    pts = []
    for i in range(10):
        r = r_out if i % 2 == 0 else r_in
        a = -math.pi / 2 + i * math.pi / 5
        pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    return lambda d: d.polygon(pts, fill=1)
GOLD = (250, 200, 50)
save("ar_star", render([(mask(star(16, 16.5, 14, 6)), GOLD)]))
# reviewed: green shield with a gold star
save("ar_reviewed", render([(mask(shield), GREEN), (mask(star(15.5, 14.5, 8, 3.4)), GOLD)]))
# revoke: grey shield with a red minus
save("ar_revoke", render([(mask(shield), GREY), (mask(lambda d: d.rectangle([10, 13, 21, 16], fill=1)), RED)]))
# partner: purple badge with a gold star (trusted developer)
save("ar_partner", render([
    (mask(lambda d: (d.polygon([(9, 20), (13, 30), (16, 26), (19, 30), (23, 20)], fill=1))), RED),
    (mask(lambda d: d.ellipse([5, 2, 27, 24], fill=1)), PURPLE),
    (mask(star(16, 13.5, 8, 3.4)), GOLD)]))
# invite: envelope with a plus
save("ar_invite", render([
    (mask(lambda d: d.rectangle([3, 8, 24, 25], fill=1)), WHITE),
    (mask(lambda d: d.line([(4, 9), (13.5, 17), (23, 9)], fill=1, width=2)), GREY),
    (mask(lambda d: (d.rectangle([23, 15, 26, 28], fill=1), d.rectangle([18, 20, 31, 23], fill=1))), GREEN)]))

# bait: fish hook with a red lure (decoys)
save("ar_bait", render([
    (mask(lambda d: (d.line([(19, 3), (19, 21)], fill=1, width=3), d.arc([8, 13, 21, 28], 0, 180, fill=1, width=3),
                     d.line([(8, 21), (8, 16)], fill=1, width=3), d.polygon([(6, 17), (11, 17), (8, 12)], fill=1))), GREY),
    (mask(lambda d: d.ellipse([21, 3, 28, 10], fill=1)), RED)]))
# game: a grass block
save("ar_game", render([
    (mask(lambda d: d.rectangle([5, 12, 26, 27], fill=1)), BROWN),
    (mask(lambda d: (d.rectangle([5, 5, 26, 12], fill=1), d.rectangle([7, 13, 9, 15], fill=1),
                     d.rectangle([15, 13, 16, 16], fill=1), d.rectangle([22, 13, 24, 14], fill=1))), GREEN)]))
# info: blue circle with an i
save("ar_info", render([
    (mask(lambda d: d.ellipse([4, 4, 27, 27], fill=1)), BLUE),
    (mask(lambda d: (d.rectangle([14, 8, 17, 11], fill=1), d.rectangle([14, 14, 17, 23], fill=1))), WHITE)]))
# chart: three bars (weekly digest)
save("ar_chart", render([
    (mask(lambda d: d.rectangle([4, 25, 27, 27], fill=1)), GREY),
    (mask(lambda d: d.rectangle([6, 15, 10, 24], fill=1)), GREEN),
    (mask(lambda d: d.rectangle([13, 8, 17, 24], fill=1)), YELLOW),
    (mask(lambda d: d.rectangle([20, 18, 24, 24], fill=1)), RED)]))
# folder (scan archive)
save("ar_folder", render([
    (mask(lambda d: (d.rectangle([3, 7, 13, 11], fill=1), d.rectangle([3, 10, 28, 26], fill=1))), YELLOW),
    (mask(lambda d: d.rectangle([3, 14, 28, 26], fill=1)), ORANGE)]))


# risk / progress bar segments: ar_bar_<l|m|r>_<g|y|r|b|e>. Drawn edge to edge so a row of them reads as one bar.
def bar_tile(part, col):
    img = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    top, bot = 10, 21
    x0 = 3 if part == "l" else 0
    x1 = 28 if part == "r" else N - 1
    out = (18, 20, 26, 255)
    d.rectangle([x0, top, x1, bot], fill=out)                    # outline
    ix0 = x0 + 1 if part == "l" else x0
    ix1 = x1 - 1 if part == "r" else x1
    d.rectangle([ix0, top + 1, ix1, bot - 1], fill=col + (255,))
    d.line([(ix0, top + 1), (ix1, top + 1)], fill=shade(col, 1.3))   # highlight
    d.line([(ix0, top + 2), (ix1, top + 2)], fill=shade(col, 1.12))
    d.line([(ix0, bot - 1), (ix1, bot - 1)], fill=shade(col, 0.68))  # shadow
    if part == "l":  # pixel-rounded left end
        for y in (top, bot):
            img.putpixel((x0, y), (0, 0, 0, 0))
    if part == "r":
        for y in (top, bot):
            img.putpixel((x1, y), (0, 0, 0, 0))
    return img


EMPTY = (44, 47, 56)
for part in "lmr":
    for key, col in (("g", GREEN), ("y", YELLOW), ("r", RED), ("b", BLUE), ("e", EMPTY)):
        save(f"ar_bar_{part}_{key}", bar_tile(part, col))

# logo: the mod icon itself
Image.open(ICON).convert("RGBA").resize((128, 128), Image.NEAREST).save(OUT / "ar_logo.png", optimize=True)

# preview sheet
files = sorted(OUT.glob("*.png"))
cols = 12
rows = (len(files) + cols - 1) // cols
sheet = Image.new("RGBA", (cols * 72 + 8, rows * 72 + 8), (49, 51, 56, 255))
for i, f in enumerate(files):
    im = Image.open(f).resize((64, 64), Image.NEAREST)
    sheet.paste(im, (8 + (i % cols) * 72, 8 + (i // cols) * 72), im)
sheet.save(OUT.parent / "emoji-preview.png")
print(len(files), "emojis")
