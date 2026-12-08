"""Pictures for scan and sandbox results: a pixel-art result card and the mod's own icon.

The card is drawn at half size with pixel fonts (no anti-aliasing) and scaled up 2x, so it matches the
custom emojis. Pillow is optional: without it the results simply have no picture.
"""
from __future__ import annotations

import io
import json
import logging
import re
import zipfile
from pathlib import Path

log = logging.getLogger("antirat.cards")

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # pragma: no cover - Pillow missing: no pictures
    Image = None  # type: ignore[assignment]

ASSETS = Path(__file__).resolve().parent.parent / "assets"
FONTS = ASSETS / "fonts"
LOGO = ASSETS / "emojis" / "ar_logo.png"
MAX_ICON = 2 * 1024 * 1024

W, H = 480, 150  # drawn size; the PNG is twice as big
BG = (27, 29, 35)
PANEL = (36, 38, 46)
TEXT = (238, 240, 245)
MUTED = (150, 156, 170)
EMPTY = (52, 56, 66)
OUTLINE = (14, 15, 19)

_fonts: dict[tuple[str, int], object] = {}


def available() -> bool:
    return Image is not None and (FONTS / "PixelifySans.ttf").is_file()


def _font(size: int, weight: str = "Medium"):
    key = (weight, size)
    if key not in _fonts:
        if weight == "label":
            f = ImageFont.truetype(str(FONTS / "Silkscreen-Bold.ttf"), size)
        else:
            f = ImageFont.truetype(str(FONTS / "PixelifySans.ttf"), size)
            try:
                f.set_variation_by_name(weight)
            except Exception:
                pass
        _fonts[key] = f
    return _fonts[key]


def _rgb(colour: int) -> tuple[int, int, int]:
    return (colour >> 16) & 255, (colour >> 8) & 255, colour & 255


def _shade(c: tuple[int, int, int], f: float) -> tuple[int, int, int]:
    return tuple(max(0, min(255, int(v * f))) for v in c)  # type: ignore[return-value]


def _fit(draw, text: str, font, width: int) -> str:
    if draw.textlength(text, font=font) <= width:
        return text
    while text and draw.textlength(text + "…", font=font) > width:
        text = text[:-1]
    return text.rstrip() + "…"


def _ascii(text: str) -> str:
    """The pixel fonts cover Latin; anything else is replaced so the card never shows boxes."""
    return "".join(ch if ord(ch) < 0x250 else "?" for ch in text or "")


# ------------------------------------------------------------------------------------------ mod icon

def mod_icon(jar: Path | str) -> bytes | None:
    """The icon the mod ships (fabric.mod.json / quilt.mod.json / mods.toml / pack.png) as a PNG, or None."""
    try:
        with zipfile.ZipFile(jar) as z:
            names = set(z.namelist())
            path = ""
            for meta in ("fabric.mod.json", "quilt.mod.json"):
                if meta in names:
                    try:
                        data = json.loads(z.read(meta).decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    icon = data.get("icon") if meta == "fabric.mod.json" else (data.get("quilt_loader", {})
                                                                                .get("metadata", {}).get("icon"))
                    if isinstance(icon, dict):  # {"16": "a.png", "128": "b.png"} -> biggest
                        sizes = sorted(icon.items(), key=lambda kv: int(kv[0]) if str(kv[0]).isdigit() else 0)
                        icon = sizes[-1][1] if sizes else ""
                    path = str(icon or "")
                    break
            if not path:
                for meta in ("META-INF/neoforge.mods.toml", "META-INF/mods.toml"):
                    if meta in names:
                        m = re.search(r'logoFile\s*=\s*"([^"]+)"', z.read(meta).decode("utf-8", "replace"))
                        if m:
                            path = m.group(1)
                            break
            if not path and "pack.png" in names:
                path = "pack.png"
            path = path.lstrip("/")
            if not path or path not in names:
                return None
            info = z.getinfo(path)
            if info.file_size > MAX_ICON:
                return None
            raw = z.read(path)
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError):
        return None
    if not raw.startswith(b"\x89PNG"):
        return None
    if Image is None:
        return raw if len(raw) < 256 * 1024 else None
    try:
        im = Image.open(io.BytesIO(raw))
        im.load()
        im = im.convert("RGBA")
        if im.width > 256 or im.height > 256:
            im.thumbnail((256, 256), Image.LANCZOS)
        out = io.BytesIO()
        im.save(out, "PNG", optimize=True)
        return out.getvalue()
    except Exception:
        return None


def _paste_icon(img, icon: bytes | None, box: tuple[int, int, int]) -> None:
    x, y, size = box
    src = None
    if icon:
        try:
            src = Image.open(io.BytesIO(icon)).convert("RGBA")
        except Exception:
            src = None
    if src is None and LOGO.is_file():
        src = Image.open(LOGO).convert("RGBA")
    if src is None:
        return
    # pixel art stays crisp, photos get smoothed
    if max(src.size) > size:
        src.thumbnail((size, size), Image.LANCZOS)
    elif max(src.size) < size:
        factor = max(1, size // max(src.size))
        src = src.resize((src.width * factor, src.height * factor), Image.NEAREST)
    img.paste(src, (x + (size - src.width) // 2, y + (size - src.height) // 2), src)


# ------------------------------------------------------------------------------------------ result card

def result_card(*, kind: str, title: str, subtitle: str, verdict: str, colour: int, icon: bytes | None = None,
                score: float | None = None, cap: float | None = None, score_text: str = "",
                chips: list[str] | None = None, stats: list[tuple[str, str]] | None = None) -> bytes | None:
    """kind: SCAN / SANDBOX, verdict: short label (SUSPICIOUS), score/cap: risk bar, chips: short facts,
    stats: (label, value) counters shown instead of the bar."""
    if not available():
        return None
    try:
        return _card(kind, title, subtitle, verdict, colour, icon, score, cap, score_text, chips or [], stats or [])
    except Exception:
        log.exception("result card")
        return None


def _card(kind, title, subtitle, verdict, colour, icon, score, cap, score_text, chips, stats) -> bytes:
    col = _rgb(colour)
    img = Image.new("RGBA", (W, H), BG + (255,))
    d = ImageDraw.Draw(img)
    d.fontmode = "1"  # crisp pixels
    # faint pixel grid
    for gx in range(0, W, 8):
        for gy in range(0, H, 8):
            d.point((gx, gy), fill=(33, 35, 42))
    d.rectangle([0, 0, W - 1, H - 1], outline=OUTLINE)
    d.rectangle([0, 0, 5, H - 1], fill=col)
    d.line([(1, 1), (1, H - 2)], fill=_shade(col, 1.3))
    d.line([(5, 1), (5, H - 2)], fill=_shade(col, 0.7))

    # icon frame
    ix, iy, isz = 18, 18, 80
    d.rectangle([ix - 3, iy - 3, ix + isz + 2, iy + isz + 2], fill=OUTLINE)
    d.rectangle([ix - 2, iy - 2, ix + isz + 1, iy + isz + 1], fill=PANEL)
    d.line([(ix - 2, iy - 2), (ix + isz + 1, iy - 2)], fill=_shade(PANEL, 1.5))
    _paste_icon(img, icon, (ix, iy, isz))

    x = 116
    d.text((x, 16), kind.upper(), font=_font(8, "label"), fill=MUTED)
    d.text((x, 26), _fit(d, _ascii(title), _font(20, "Bold"), W - x - 14), font=_font(20, "Bold"), fill=TEXT)
    if subtitle:
        d.text((x, 52), _fit(d, _ascii(subtitle), _font(11), W - x - 14), font=_font(11), fill=MUTED)

    # verdict pill
    label = verdict.upper()
    lf = _font(8, "label")
    tw = int(d.textlength(label, font=lf))
    py = 72
    d.rectangle([x - 1, py - 1, x + tw + 13, py + 15], fill=OUTLINE)
    d.rectangle([x, py, x + tw + 12, py + 14], fill=col)
    d.line([(x, py), (x + tw + 12, py)], fill=_shade(col, 1.3))
    d.line([(x, py + 14), (x + tw + 12, py + 14)], fill=_shade(col, 0.65))
    d.text((x + 6, py + 3), label, font=lf, fill=OUTLINE if sum(col) > 380 else TEXT)

    # chips (short facts) next to the pill
    cx = x + tw + 22
    cf = _font(11)
    for chip in chips[:4]:
        chip = _ascii(chip)
        cw = int(d.textlength(chip, font=cf))
        if cx + cw + 12 > W - 12:
            break
        d.rectangle([cx, py, cx + cw + 10, py + 14], fill=PANEL, outline=OUTLINE)
        d.text((cx + 5, py + 1), chip, font=cf, fill=TEXT)
        cx += cw + 16

    # risk / progress bar
    if score is not None and cap:
        segs, sw, gap, by = 20, 14, 2, 112
        filled = max(0, min(segs, round(segs * float(score) / float(cap))))
        if score > 0 and filled == 0:
            filled = 1
        for i in range(segs):
            sx = x + i * (sw + gap)
            c = col if i < filled else EMPTY
            d.rectangle([sx - 1, by - 1, sx + sw, by + 10], fill=OUTLINE)
            d.rectangle([sx, by, sx + sw - 1, by + 9], fill=c)
            d.line([(sx, by), (sx + sw - 1, by)], fill=_shade(c, 1.3))
            d.line([(sx, by + 9), (sx + sw - 1, by + 9)], fill=_shade(c, 0.65))
        if score_text:
            d.text((x, by + 16), score_text.upper(), font=_font(8, "label"), fill=MUTED)

    elif stats:
        sx, by = x, 106
        for label, value in stats[:4]:
            d.text((sx, by), _ascii(str(value)), font=_font(20, "Bold"), fill=TEXT)
            d.text((sx, by + 24), label.upper(), font=_font(8, "label"), fill=MUTED)
            sx += max(70, int(d.textlength(label.upper(), font=_font(8, "label"))) + 18)

    # brand
    bf = _font(8, "label")
    brand = "ANTIRAT"
    bw = int(d.textlength(brand, font=bf))
    d.text((W - bw - 12, H - 16), brand, font=bf, fill=_shade(MUTED, 0.8))

    big = img.resize((W * 2, H * 2), Image.NEAREST)
    out = io.BytesIO()
    big.convert("RGB").save(out, "PNG", optimize=True)
    return out.getvalue()


def banner() -> bytes | None:
    """Profile banner (680x240 drawn, 1360x480 PNG): logo, name, tagline on the pixel grid."""
    if not available():
        return None
    bw, bh = 680, 240
    img = Image.new("RGBA", (bw, bh), BG + (255,))
    d = ImageDraw.Draw(img)
    d.fontmode = "1"
    for gx in range(0, bw, 8):
        for gy in range(0, bh, 8):
            d.point((gx, gy), fill=(36, 38, 46))
    red = (216, 48, 47)
    d.rectangle([0, bh - 10, bw, bh], fill=red)
    d.line([(0, bh - 10), (bw, bh - 10)], fill=_shade(red, 1.3))
    _paste_icon(img, None, (240, 52, 96))  # leaves room for the avatar on the left
    d.text((354, 66), "AntiRat", font=_font(40, "Bold"), fill=TEXT)
    d.text((356, 114), "Rat mod scanner & sandbox", font=_font(16), fill=MUTED)
    tx = 356
    for lab, c in (("SCAN", (67, 181, 96)), ("SANDBOX", (64, 140, 230)), ("REPORT", red)):
        f = _font(8, "label")
        tw = int(d.textlength(lab, font=f))
        d.rectangle([tx, 144, tx + tw + 12, 158], fill=c, outline=OUTLINE)
        d.text((tx + 6, 147), lab, font=f, fill=OUTLINE if sum(c) > 380 else TEXT)
        tx += tw + 22
    big = img.resize((bw * 2, bh * 2), Image.NEAREST)
    out = io.BytesIO()
    big.convert("RGB").save(out, "PNG", optimize=True)
    return out.getvalue()


# ------------------------------------------------------------------------------------------ running animation

_running: bytes | None = None


def running_gif() -> bytes | None:
    """Small animated picture for a running sandbox job (64x64 drawn, 128x128 GIF): the AntiRat logo on a pixel
    'screen' with a scan line moving over it. Drawn once and cached; status edits keep the attachment, so it is only
    uploaded once per job."""
    global _running
    if _running is not None or Image is None:
        return _running
    size, frames, out_frames = 64, 16, []
    blue = (64, 140, 230)
    logo = None
    if LOGO.is_file():
        logo = Image.open(LOGO).convert("RGBA")
        logo.thumbnail((28, 28), Image.NEAREST)
    for i in range(frames):
        img = Image.new("RGB", (size, size), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([3, 3, size - 4, size - 4], fill=PANEL, outline=_shade(blue, 0.8))
        for gx in range(7, size - 6, 4):
            for gy in range(7, size - 6, 4):
                d.point((gx, gy), fill=EMPTY)
        if logo is not None:
            img.paste(logo, ((size - logo.width) // 2, (size - logo.height) // 2), logo)
        y = 6 + round(i * (size - 13) / (frames - 1))
        for k, f in enumerate((1.0, 0.6, 0.35, 0.2)):  # beam with a fading trail above it
            yy = y - k * 2
            if 5 < yy < size - 5:
                d.line([(5, yy), (size - 6, yy)], fill=_shade(blue, f) if k else (150, 200, 255))
        if i % 4 < 2:  # blinking "REC" dot
            d.rectangle([size - 12, 7, size - 9, 10], fill=(216, 48, 47))
        out_frames.append(img.resize((size * 2, size * 2), Image.NEAREST).quantize(colors=32))
    buf = io.BytesIO()
    out_frames[0].save(buf, "GIF", save_all=True, append_images=out_frames[1:], duration=80, loop=0, disposal=1,
                       optimize=True)
    _running = buf.getvalue()
    return _running
