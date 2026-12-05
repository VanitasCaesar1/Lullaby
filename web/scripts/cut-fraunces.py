#!/usr/bin/env python3
"""Cuts the one static Fraunces the hosted pages load: web/public/fonts/fraunces-lullaby.woff2.

The hosted pages set titles from 22 to 32px at weight 500, never italic, so they need one static instance, not the
118 KB variable file. Every axis is pinned to the website's smallest display setting: opsz 36, SOFT 100, WONK 0,
weight 500. The source is the Latin `full` file of @fontsource-variable/fraunces 5.3.0 (the version the website pins),
licensed under the SIL Open Font License 1.1.

The file is named with the first eight characters of its SHA-256 (`fraunces-lullaby.<hash>.woff2`) because the server
caches `/fonts/*` as immutable; `npm run check:design` fails when a name and its content disagree. The hosted
`@font-face` in src/index.css names the file, so a new cut means editing the name there too.

Needs fontTools and brotli (`pip install fonttools brotli`) and the package, which is not a dependency of web/:

    npm install --no-save @fontsource-variable/fraunces@5.3.0
    python3 scripts/cut-fraunces.py

An optional argument names the source file instead of the one under node_modules. Run by hand; the output is
committed, so building web/ needs no Python.
"""
import hashlib
import sys
from pathlib import Path

from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE = ROOT / "node_modules/@fontsource-variable/fraunces/files/fraunces-latin-full-normal.woff2"
OUT_DIR = ROOT / "public/fonts"


def main() -> None:
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_SOURCE
    font = instantiateVariableFont(
        TTFont(source), {"SOFT": 100, "WONK": 0, "opsz": 36, "wght": 500}, updateFontNames=False
    )
    font.flavor = "woff2"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    scratch = OUT_DIR / "fraunces-lullaby.woff2.tmp"
    font.save(scratch)
    digest = hashlib.sha256(scratch.read_bytes()).hexdigest()[:8]
    for stale in OUT_DIR.glob("fraunces-lullaby.*.woff2"):
        stale.unlink()
    out = OUT_DIR / f"fraunces-lullaby.{digest}.woff2"
    scratch.rename(out)
    print(f"wrote {out} ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
