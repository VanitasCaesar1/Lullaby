#!/usr/bin/env python3
"""Cuts the static Fraunces files in site/assets/fonts/ that the social images use.

The page loads Fraunces as a variable font (@fontsource-variable/fraunces) with its SOFT axis turned up. next/og
(Satori) cannot read variable fonts or WOFF2, so the images need static instances: soft, display size, Latin only.

Needs fontTools (`pip install fonttools`) and the variable font files from Google Fonts
(https://github.com/google/fonts/tree/main/ofl/fraunces), licensed under the SIL Open Font License 1.1
(site/assets/fonts/OFL-Fraunces.txt; the licence reserves no font name).

    python3 site/scripts/cut-og-fonts.py 'Fraunces[SOFT,WONK,opsz,wght].ttf' 'Fraunces-Italic[SOFT,WONK,opsz,wght].ttf'
"""
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

OUT = Path(__file__).resolve().parent.parent / "assets" / "fonts"
TEXT = list(range(0x20, 0x7F)) + list(range(0xA0, 0x180)) + [
    0x2018, 0x2019, 0x201C, 0x201D, 0x2013, 0x2014, 0x2026, 0x2022, 0x00B7, 0x2192,
]


def cut(source: str, target: str, weight: float, wonk: float) -> None:
    font = instantiateVariableFont(
        TTFont(source), {"SOFT": 100, "WONK": wonk, "opsz": 144, "wght": weight}, updateFontNames=False
    )
    options = subset.Options()
    options.layout_features = ["kern", "liga", "calt", "ccmp", "locl", "mark", "mkmk", "pnum", "tnum", "lnum"]
    options.name_IDs = ["*"]
    options.notdef_outline = True
    subsetter = subset.Subsetter(options)
    subsetter.populate(unicodes=TEXT)
    subsetter.subset(font)
    font.flavor = "woff"
    font.save(OUT / target)
    print(f"wrote {OUT / target}")


if __name__ == "__main__":
    roman, italic = sys.argv[1], sys.argv[2]
    cut(roman, "fraunces-soft-500.woff", 500, 0)
    cut(italic, "fraunces-soft-italic-420.woff", 420, 1)
