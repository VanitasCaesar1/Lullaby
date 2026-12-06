"""Crops the raw captures into captures/, or writes the published images from the 2x render.

    python3 export.py crops   raw/ captures/
    python3 export.py publish raw/bento@2x.png ../../site/public/press/

Needs Pillow. The crop boxes are in the captures' own pixels (3x for the sign-in pages, 2x for the brands).
"""
import shutil
import sys
from pathlib import Path

from PIL import Image

CROPS = {
    'card-en.png': ('signin-en.png', (132, 225, 1428, 1010)),
    'card-hi.png': ('signin-hi.png', (132, 225, 1428, 1010)),
    'brand-pale-crop.png': ('brand-pale.png', (20, 40, 940, 720)),
    'brand-tint-crop.png': ('brand-tint.png', (20, 40, 940, 720)),
    'brand-ink-crop.png': ('brand-ink.png', (20, 40, 940, 720)),
}
WHOLE = ['phone-code.png', 'console-users.png', 'hero.png']
FIELD = (6, 10, 32)  # the page colour of bento.html


def crops(raw: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, (source, box) in CROPS.items():
        Image.open(raw / source).crop(box).save(out / name, optimize=True)
    for name in WHOLE:
        shutil.copyfile(raw / name, out / name)


def publish(render: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    im = Image.open(render).convert('RGB')
    im.save(out / 'lullaby-bento@2x.jpg', quality=90, optimize=True, progressive=True)
    im.resize((1600, 900), Image.LANCZOS).save(out / 'lullaby-bento.png', optimize=True)
    # GitHub's social preview (1280 x 640) and the landing page's Open Graph card (1200 x 630): the whole bento,
    # fitted on the page colour, nothing cropped.
    for name, (w, h), pad in [('lullaby-social.png', (1280, 640), 20), ('lullaby-og.png', (1200, 630), 18)]:
        scale = min((w - 2 * pad) / im.width, (h - 2 * pad) / im.height)
        fitted = im.resize((round(im.width * scale), round(im.height * scale)), Image.LANCZOS)
        card = Image.new('RGB', (w, h), FIELD)
        card.paste(fitted, ((w - fitted.width) // 2, (h - fitted.height) // 2))
        card.save(out / name, optimize=True)


if __name__ == '__main__':
    {'crops': crops, 'publish': publish}[sys.argv[1]](Path(sys.argv[2]), Path(sys.argv[3]))
