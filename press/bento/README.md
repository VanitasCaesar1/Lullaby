# The bento

The overview image of Lullaby in `site/public/press/`: six tiles of real screens in the website's night look. It is
used by the README and, as `lullaby-og.png`, by the landing page's link preview.

| File | Size | For |
|---|---|---|
| `lullaby-bento@2x.jpg` | 3200 x 1800 | print, slides |
| `lullaby-bento.png` | 1600 x 900 | the README |
| `lullaby-social.png` | 1280 x 640 | GitHub's social preview (repository settings) |
| `lullaby-og.png` | 1200 x 630 | the landing page's Open Graph image |

`bento.html` lays out the tiles at 1600 x 900 in the site's fonts (from `site/node_modules`). The pictures in
`captures/` are real screens: the hero tile is the live landing page (`hero.mjs`); the others come from the web app's
screenshot harness with its mocked API (`capture.mjs`, `shots.json`; no backend), at 2x to 3x.

## Making it again

Needs `site/` and `web/` dependencies installed (`npm ci` in each, and `npx playwright install webkit` in `web/`),
and Python 3 with Pillow.

```bash
cd web
node ../press/bento/capture.mjs --web . --out ../press/bento/raw ../press/bento/shots.json
node ../press/bento/hero.mjs ../press/bento/raw
python3 ../press/bento/export.py crops ../press/bento/raw ../press/bento/captures
node ../press/bento/render.mjs ../press/bento/bento.html ../press/bento/raw/bento@2x.png
python3 ../press/bento/export.py publish ../press/bento/raw/bento@2x.png ../site/public/press
rm -r ../press/bento/raw
```

Look at the result before committing it: every label must still describe what its tile shows.
