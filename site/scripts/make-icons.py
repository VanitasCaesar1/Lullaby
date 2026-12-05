#!/usr/bin/env python3
"""Draws the site's raster icons from the mark in components/logo.tsx (the same drawing as app/icon.svg).

Writes, next to the sources that use them:
  app/favicon.ico              16, 32 and 48 px, from the small-size drawing (heavier, shorter eyes and tighter corners)
  app/apple-icon.png           180 px, full-bleed square (iOS rounds it), the sleeper at 78% of the height
  public/icon-192.png          the manifest's icons: the rounded tile at 192 and 512 px
  public/icon-512.png
  public/icon-maskable-512.png full-bleed, the sleeper inside the maskable safe zone

Needs Pillow only (`pip install pillow`). Everything is drawn at 8x and scaled down, so the edges are smooth. The
outputs are committed; run this again only when the mark changes:

    python3 site/scripts/make-icons.py
"""
import math
import struct
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw

SITE = Path(__file__).resolve().parent.parent

# The mark's 1024-unit box. The sleeper is drawn with transform="translate(-61 -46) scale(1.12)".
SLEEPER_SCALE, SLEEPER_DX, SLEEPER_DY = 1.12, -61.0, -46.0
SKY_TOP, SKY_BOTTOM = (0x0F, 0x16, 0x47), (0x22, 0x38, 0xC8)
BODY_TOP, BODY_BOTTOM = (0xFF, 0xFA, 0xF0), (0xEF, 0xCF, 0x92)
EYES = (0x12, 0x1A, 0x4A)
EYE_CURVES = [((370, 490), (420, 545), (470, 490)), ((554, 490), (604, 545), (654, 490))]
# For 16 px: a shorter eye so the heavier stroke leaves a gap of about a pixel between the two.
SMALL_EYE_CURVES = [((385, 490), (420, 545), (455, 490)), ((569, 490), (604, 545), (639, 490))]


def sleeper_outline():
    """The sleeper's outline in the tile's units, as a polygon, after the transform."""
    pts = []
    cy = 577 - math.sqrt(210**2 - 150**2)  # the head's circle: centre (512, cy), radius 210
    a0 = math.atan2(577 - cy, 362 - 512)
    a1 = math.atan2(577 - cy, 662 - 512) + 2 * math.pi  # clockwise over the top, the long way round
    for i in range(241):
        a = a0 + (a1 - a0) * i / 240
        pts.append((512 + 210 * math.cos(a), cy + 210 * math.sin(a)))

    def cubic(p0, p1, p2, p3):
        return [
            tuple((1 - t) ** 3 * p0[k] + 3 * (1 - t) ** 2 * t * p1[k] + 3 * (1 - t) * t**2 * p2[k] + t**3 * p3[k] for k in (0, 1))
            for t in (i / 40 for i in range(1, 41))
        ]

    def quad(p0, p1, p2):
        return [tuple((1 - t) ** 2 * p0[k] + 2 * (1 - t) * t * p1[k] + t**2 * p2[k] for k in (0, 1)) for t in (i / 30 for i in range(1, 31))]

    pts += cubic((662, 577), (630, 610), (612, 632), (618, 672))
    pts += [(690, 796)]
    pts += quad((690, 796), (708, 852), (642, 852))
    pts += [(382, 852)]
    pts += quad((382, 852), (316, 852), (334, 796))
    pts += [(406, 672)]
    pts += cubic((406, 672), (412, 632), (394, 610), (362, 577))
    return [(x * SLEEPER_SCALE + SLEEPER_DX, y * SLEEPER_SCALE + SLEEPER_DY) for x, y in pts]


def gradient(size, top, bottom, box=None):
    """A vertical two-colour gradient the size of the image; `box` is the (top, bottom) in pixels it runs between."""
    w, h = size
    top_y, bottom_y = box if box else (0, h)
    ramp = Image.linear_gradient("L").resize((w, max(1, round(bottom_y - top_y))), Image.BICUBIC)
    full = Image.new("L", (w, h), 0)
    full.paste(255, (0, round(bottom_y), w, h))
    full.paste(ramp, (0, round(top_y)))
    return Image.composite(Image.new("RGB", size, bottom), Image.new("RGB", size, top), full)


def render(size, radius, eye_width, height_share=None, square=False, curves=EYE_CURVES):
    """The mark at size × size. `height_share` rescales the sleeper to that share of the tile's height, centred."""
    s = size * (8 if size < 256 else 4) / 1024  # px per unit, supersampled
    px = round(1024 * s)
    outline = sleeper_outline()
    ys = [p[1] for p in outline]
    xs = [p[0] for p in outline]
    k, ox, oy = 1.0, 0.0, 0.0
    if height_share:
        k = height_share * 1024 / (max(ys) - min(ys))
        # Centre the sleeper's box in the tile, a little above the middle where the eye of a viewer rests.
        ox = 512 - k * (min(xs) + max(xs)) / 2
        oy = 506 - k * (min(ys) + max(ys)) / 2
    place = lambda p: ((p[0] * k + ox) * s, (p[1] * k + oy) * s)

    tile = gradient((px, px), SKY_TOP, SKY_BOTTOM).convert("RGBA")
    mask = Image.new("L", (px, px), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, px - 1, px - 1), radius=0 if square else radius * s, fill=255)
    tile.putalpha(mask)

    top, bottom = place((0, min(ys)))[1], place((0, max(ys)))[1]
    body = gradient((px, px), BODY_TOP, BODY_BOTTOM, (top, bottom)).convert("RGBA")
    shape = Image.new("L", (px, px), 0)
    ImageDraw.Draw(shape).polygon([place(p) for p in outline], fill=255)
    body.putalpha(shape)
    tile.alpha_composite(body)

    # The closed eyes: round-capped strokes, drawn as discs along each curve.
    eyes = Image.new("L", (px, px), 0)
    draw = ImageDraw.Draw(eyes)
    r = eye_width * k * s / 2
    for p0, p1, p2 in curves:
        for i in range(161):
            t = i / 160
            x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t**2 * p2[0]
            y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t**2 * p2[1]
            # The eyes are drawn in the tile's units without the sleeper's transform, so they move with `k` only.
            cx, cy = (x * k + ox) * s, (y * k + oy) * s
            draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=255)
    ink = Image.new("RGBA", (px, px), EYES + (255,))
    ink.putalpha(eyes)
    tile.alpha_composite(ink)
    return tile.resize((size, size), Image.LANCZOS)


def ico(images):
    """An .ico holding each image as an embedded PNG."""
    blobs = []
    for im in images:
        buf = BytesIO()
        im.save(buf, "PNG", optimize=True)
        blobs.append(buf.getvalue())
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    for im, blob in zip(images, blobs):
        w = im.width if im.width < 256 else 0
        entries += struct.pack("<BBBBHHII", w, w, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
    return head + entries + b"".join(blobs)


def main():
    # The default drawing: eyes 46 units wide, tile corners 232.
    for size in (192, 512):
        render(size, 232, 46).save(SITE / "public" / f"icon-{size}.png", optimize=True)
    # Maskable: the platform's own mask crops it, so no corners and the sleeper well inside the safe zone.
    render(512, 0, 46, height_share=0.62, square=True).convert("RGB").save(SITE / "public" / "icon-maskable-512.png", optimize=True)
    # iOS rounds the corners itself.
    render(180, 0, 46, height_share=0.78, square=True).convert("RGB").save(SITE / "app" / "apple-icon.png", optimize=True)
    # Small sizes: heavier eyes (56 units, shorter) and tighter corners (200) so both eyes still read at 16 px.
    (SITE / "app" / "favicon.ico").write_bytes(ico([render(n, 200, 56, curves=SMALL_EYE_CURVES) for n in (16, 32, 48)]))
    for name in ("app/favicon.ico", "app/apple-icon.png", "public/icon-192.png", "public/icon-512.png", "public/icon-maskable-512.png"):
        print("wrote", SITE / name)


if __name__ == "__main__":
    main()
