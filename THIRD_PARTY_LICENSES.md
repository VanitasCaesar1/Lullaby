# Third-party licences

Code copied into this repository from other projects. Dependencies installed through Cargo or npm carry their own
licences in their packages and are not listed here.

## shadcn/ui

shadcn/ui — https://github.com/shadcn-ui/ui — components vendored in `web/src/components/shadcn/` (see its
`UPSTREAM.md` for the local changes).

MIT License

Copyright (c) 2023 shadcn

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## PanelUI

PanelUI — https://github.com/panel-ui/PanelUI (https://panelui.dev) — the data parts `kpi`, `stat`, `rolling-number`
and `range-meter`, vendored in `web/src/components/panelui/` from the npm package `panelui-web` 0.6.0 (see its
`UPSTREAM.md` for the local changes). The package declares `"license": "MIT"`; the text below is the repository's
`LICENSE`.

MIT License

Copyright (c) 2026 Khalid Abdi

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Fraunces

Fraunces — https://github.com/undercasetype/Fraunces — static instances cut from the variable font for the website's
social images, in `site/assets/fonts/` (made by `site/scripts/cut-og-fonts.py`), and a small italic cut for the landing
headline, `fraunces-italic-display.woff2` (made by `site/scripts/cut-web-fonts.py`); the page's own Fraunces comes from
the `@fontsource-variable/fraunces` package. Copyright 2018 The Fraunces Project
Authors. Licensed under the SIL Open Font License, Version 1.1: the full text is in
`site/assets/fonts/OFL-Fraunces.txt`.

## JetBrains Mono

JetBrains Mono — https://github.com/JetBrains/JetBrainsMono — the monospace face of the website's code, installed as
the `@fontsource-variable/jetbrains-mono` package and self-hosted (Latin subset, variable weight). Copyright 2020 The
JetBrains Mono Project Authors. Licensed under the SIL Open Font License, Version 1.1:
https://openfontlicense.org/open-font-license-official-text/ (the package ships the full text in its `LICENSE` file).
