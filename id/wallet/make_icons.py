"""
Generate the PWA icon PNGs.

    python id/wallet/make_icons.py

Draws the same shapes as icon.svg rather than rasterising it, so there is
no SVG-rendering dependency. Chrome will happily use the SVG; these exist
because iOS needs a PNG for the home-screen icon, and maskable icons need
raster too.

Re-run after editing icon.svg to keep them in step.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent
SIZES = {"icon-192.png": 192, "icon-512.png": 512, "icon-180.png": 180}

BG_TOP, BG_BOTTOM = (26, 35, 46), (11, 15, 20)
CARD = (19, 26, 34)
INK, DIM = (232, 238, 245), (138, 155, 176)
BLUE, GREEN = (106, 160, 208), (62, 201, 154)


def _lerp(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def draw(size: int) -> Image.Image:
    # Work at 4x and downsample — cheap, effective antialiasing.
    s = size * 4
    img = Image.new("RGB", (s, s), BG_BOTTOM)
    d = ImageDraw.Draw(img)

    for y in range(s):                      # diagonal-ish background wash
        d.line([(0, y), (s, y)], fill=_lerp(BG_TOP, BG_BOTTOM, y / s))

    u = s / 512.0                           # the SVG's coordinate space
    def px(*vals):
        return [v * u for v in vals]

    # card body
    x0, y0, x1, y1 = px(126, 146, 386, 322)
    d.rounded_rectangle([x0, y0, x1, y1], radius=22 * u, fill=CARD,
                        outline=BLUE, width=max(1, round(7 * u)))

    # avatar
    cx, cy, r = px(181, 201, 21)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=BLUE)

    # name + handle
    d.rounded_rectangle(px(216, 190, 342, 203), radius=6.5 * u, fill=INK)
    d.rounded_rectangle(px(216, 214, 302, 224), radius=5 * u, fill=DIM)

    # trust bar — track, then the filled portion
    d.rounded_rectangle(px(160, 256, 352, 267), radius=5.5 * u, fill=(10, 16, 23))
    d.rounded_rectangle(px(160, 256, 280, 267), radius=5.5 * u, fill=GREEN)

    # fingerprint groups
    for i in range(4):
        left = 160 + i * 42
        d.rounded_rectangle(px(left, 286, left + 34, 294), radius=4 * u, fill=DIM)

    return img.resize((size, size), Image.LANCZOS)


def main() -> None:
    for name, size in SIZES.items():
        path = OUT / name
        draw(size).save(path, "PNG", optimize=True)
        print(f"  {name}  {size}x{size}  {path.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
