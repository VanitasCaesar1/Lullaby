#!/usr/bin/env python3
"""Cuts the italic Fraunces the landing headline uses, so the page does not ship the full 150 KB italic.

The headline's second line ("to bed.") is Fraunces italic at display size with the WONK axis on. The only italic text
on the site is a short phrase of lowercase letters, so this keeps the lowercase alphabet and basic punctuation, pins
opsz 144, SOFT 100 and WONK 1, and leaves the weight axis open between 300 and 500 so the weight can still be tuned in
CSS. Output: site/assets/fonts/fraunces-italic-display.woff2 (loaded by app/layout.tsx).

Source: the variable font in @fontsource-variable/fraunces (SIL Open Font License 1.1, site/assets/fonts/OFL-Fraunces.txt).
Needs fontTools and brotli (`pip install fonttools brotli`):

    python3 site/scripts/cut-web-fonts.py
"""
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

SITE = Path(__file__).resolve().parent.parent
SOURCE = SITE / "node_modules/@fontsource-variable/fraunces/files/fraunces-latin-full-italic.woff2"
TARGET = SITE / "assets/fonts/fraunces-italic-display.woff2"
TEXT = list(range(0x61, 0x7B)) + [0x20, 0x2E, 0x2C, 0x2019]


def main() -> None:
    font = TTFont(SOURCE)
    options = subset.Options()
    options.layout_features = ["kern", "liga", "calt", "ccmp", "locl", "mark", "mkmk"]
    options.name_IDs = [1, 2, 3, 4, 6]
    options.notdef_outline = True
    options.flavor = "woff2"
    subsetter = subset.Subsetter(options)
    subsetter.populate(unicodes=TEXT)
    subsetter.subset(font)
    # Subset first: instancing a font with lazily loaded variations trips on glyphs the subset has dropped.
    font = instantiateVariableFont(
        font, {"opsz": 144, "SOFT": 100, "WONK": 1, "wght": (300, 500)}, updateFontNames=False
    )
    font.flavor = "woff2"
    font.save(TARGET)
    print(f"wrote {TARGET} ({TARGET.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
