"""Turn the static README banner into an animated GIF.

Effects, all composited onto docs/assets/readme-banner.png:
  1. A green scan-line sweeping left to right (the antivirus "scanning" motif).
  2. A pulsing glow on the green light at the base of the phone.
  3. A rotating radar sweep inside the radar circle, bottom right.

Run:  python docs/assets/animate_banner.py
Out:  docs/assets/readme-banner-animated.gif
"""

import math
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

HERE = Path(__file__).parent
SRC = HERE / "readme-banner.png"
OUT = HERE / "readme-banner-animated.gif"

WIDTH = 864                       # README content width; keeps the GIF small
FRAMES = 24
DURATION_MS = 70
COLORS = 128

SCAN_GREEN = (0, 255, 140)
RADAR_GREEN = (80, 255, 180)


def dim(color: tuple[int, int, int], strength: float) -> tuple[int, int, int]:
    """Pre-multiplied color for drawing on a black overlay (screen blend)."""
    return tuple(min(255, int(c * strength)) for c in color)


def scan_band(draw: ImageDraw.ImageDraw, w: int, h: int, t: float) -> None:
    """Vertical soft-edged band sweeping across, centred at fraction t of width."""
    cx = t * w
    half = w * 0.05
    steps = 20
    for i in range(-steps, steps + 1):
        x = cx + (i / steps) * half
        strength = 0.35 * (1 - abs(i) / steps) ** 2
        if strength <= 0.01:
            continue
        draw.rectangle([x - 1, 0, x + 1, h], fill=dim(SCAN_GREEN, strength))


def pulse_glow(draw: ImageDraw.ImageDraw, w: int, h: int, phase: float) -> None:
    """Breathing radial glow at the green light under the phone (centre-bottom)."""
    cx, cy = 0.5 * w, 0.88 * h
    intensity = 0.5 + 0.5 * math.sin(phase)      # 0..1
    radius = (0.06 + 0.03 * intensity) * w
    steps = 12
    for i in range(steps, 0, -1):
        r = radius * i / steps
        strength = 0.22 * intensity * (1 - i / steps) ** 1.5
        if strength <= 0.01:
            continue
        draw.ellipse([cx - r, cy - r * 0.45, cx + r, cy + r * 0.45],
                     fill=dim(SCAN_GREEN, strength))


def radar_sweep(draw: ImageDraw.ImageDraw, w: int, h: int, angle: float) -> None:
    """Rotating sweep with a fading trail inside the radar circle, bottom right."""
    cx, cy = 0.905 * w, 0.78 * h
    r = 0.048 * w
    for k in range(8):                            # trail: older = dimmer
        a = angle - k * 0.10
        strength = 0.5 * (1 - k / 8)
        x, y = cx + r * math.cos(a), cy + r * math.sin(a)
        draw.line([cx, cy, x, y], fill=dim(RADAR_GREEN, strength), width=1)


def main() -> None:
    base = Image.open(SRC).convert("RGB")
    h = int(base.height * WIDTH / base.width)
    base = base.resize((WIDTH, h), Image.LANCZOS)
    w = base.width

    shared_palette = base.quantize(colors=COLORS)
    frames = []
    for f in range(FRAMES):
        t = f / FRAMES
        overlay = Image.new("RGB", (w, h), (0, 0, 0))
        d = ImageDraw.Draw(overlay)
        scan_band(d, w, h, -0.05 + 1.1 * t)       # sweep fully in and out
        pulse_glow(d, w, h, phase=2 * math.pi * t)
        radar_sweep(d, w, h, angle=2 * math.pi * t)
        frame = ImageChops.screen(base, overlay)
        frames.append(frame.quantize(palette=shared_palette, dither=Image.Dither.NONE))

    frames[0].save(OUT, save_all=True, append_images=frames[1:],
                   duration=DURATION_MS, loop=0, optimize=True)
    print(f"wrote {OUT} ({OUT.stat().st_size / 1e6:.1f} MB, {FRAMES} frames, {w}x{h})")


if __name__ == "__main__":
    main()
