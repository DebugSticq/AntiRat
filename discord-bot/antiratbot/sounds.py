"""Short warning sound for malicious sandbox results, synthesised in code (no sound file in the repository).

Discord shows a play button for it: as an attached file, or - with ALARM_SOUND_URL set to a direct link to an audio
file - as the inline audio player Discord now shows for audio links (nothing is uploaded then).
"""
from __future__ import annotations

import io
import math
import struct
import wave

RATE = 22050
_cache: bytes | None = None


def _tone(freq: float, seconds: float, volume: float = 0.45) -> list[float]:
    n = int(RATE * seconds)
    out = []
    for i in range(n):
        t = i / RATE
        # square-ish tone (odd harmonics) with a short attack and release so it does not click
        v = sum(math.sin(2 * math.pi * freq * k * t) / k for k in (1, 3, 5))
        env = min(1.0, i / (RATE * 0.01), (n - i) / (RATE * 0.03))
        out.append(v * env * volume * 0.8)
    return out


def alarm_wav() -> bytes:
    """About 1.3 s: three falling two-tone beeps, 16-bit mono WAV (~57 KB)."""
    global _cache
    if _cache is None:
        samples: list[float] = []
        for _ in range(3):
            samples += _tone(988, 0.16) + _tone(740, 0.16) + [0.0] * int(RATE * 0.11)
        buf = io.BytesIO()
        with wave.open(buf, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(RATE)
            w.writeframes(b"".join(struct.pack("<h", max(-32767, min(32767, int(s * 32767)))) for s in samples))
        _cache = buf.getvalue()
    return _cache
