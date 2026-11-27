# Colour

Colour comes in three layers. Layer 1 is the scales: twelve steps per hue, each step with one job. Layer 2 is the
semantic tokens, the only colour names components use. Layer 3 is the few tokens a single component needs. The token
table is `web/scripts/gen-tokens.mjs`; it writes `web/src/styles/tokens.css`.

## Rules

- Components use the semantic tokens (`--lx-fg`, `--lx-surface`, `--lx-solid`, `--lx-danger-fg` …) and nothing else:
  no scale step, no hex, no Tailwind palette class.
- Each scale step has one job ([Scales and step jobs](#scales-and-step-jobs)). Pick the token by its job, not by how
  it looks.
- The accent marks the one primary action, the selection and links. Everything else is grey.
- Status colours (danger, success, warning, info) are fixed. A brand never changes them, so an error can't look like a
  success.
- Text on a solid fill is `--lx-on-solid` (or `--lx-{status}-on-solid`), never white or black.
- `--lx-fg-subtle` is for placeholders only, never body text.
- Brand colours are generated on the server, in OKLCH, and stored with the brand. The browser never re-derives them.
- Text reaches 4.5:1 and controls and focus rings 3:1. Lullaby's defaults pass; a brand is checked when it is saved.

## Scales and step jobs

Six hues: `accent` and `gray` (an operator's brand replaces both on the hosted frame) and the fixed status hues `red`,
`green`, `amber` and `blue`. Each is `--lx-{hue}-1` … `--lx-{hue}-12`, light and dark.

| Step | Job |
|---|---|
| 1 | Page background |
| 2 | Subtle background: trays, sunken areas |
| 3, 4, 5 | Component background: rest, hover, pressed or selected |
| 6 | Border of non-interactive things: dividers, card edges |
| 7 | Border of interactive things: inputs, outline buttons |
| 8 | Strong border and the focus ring |
| 9 | Solid fill: buttons, the brand colour itself |
| 10 | Solid fill on hover |
| 11 | Low-contrast text in the hue: links, tags |
| 12 | High-contrast text |

Lullaby's own grey keeps the soft look's values: its step 6 (dividers) is lighter than step 5 in light and darker in
dark, so hairlines stay faint.

The server also works out each step's alpha twin (`#rrggbbaa`: the colour that, laid over step 1, gives the solid
step) and sends it to the frame (`--b-accent-a1` …); the token file doesn't use them yet.

## Semantic tokens

| Token | From | Job |
|---|---|---|
| `--lx-bg` | gray 1 | The page |
| `--lx-bg-subtle` | gray 2 | Sunken areas: console fields, copied values, the hosted card's other ways in |
| `--lx-surface` | `#ffffff` / `#10163a` | Cards |
| `--lx-surface-raised` | `#ffffff` / `#141b44` | Popovers, menus, dialogs |
| `--lx-overlay` | `#04061a` / `#02030f` | The scrim: 55% under a dialog, 10% under a sheet |
| `--lx-fill`, `--lx-fill-hover`, `--lx-fill-pressed` | gray 3, 4, 5 | Neutral component backgrounds |
| `--lx-hover`, `--lx-hover-strong` | translucent ink or white | A hover laid over any surface |
| `--lx-skeleton`, `--lx-skeleton-strong` | translucent ink or white | Skeleton bars |
| `--lx-fg` | gray 12 | Text |
| `--lx-fg-muted` | gray 11 | Secondary text, help, captions |
| `--lx-fg-subtle` | gray 10 | Placeholders only |
| `--lx-border` | gray 6 | Dividers, card hairlines |
| `--lx-border-interactive` | gray 7 | Inputs, the flush card's edge |
| `--lx-border-strong` | gray 8 | Strong borders, the scrollbar, a neutral status dot |
| `--lx-ring` | accent 8 | The focus ring |
| `--lx-solid`, `--lx-solid-hover` | accent 9, 10 | The primary button, the selection |
| `--lx-on-solid` | the chosen label | Text and icons on `--lx-solid` |
| `--lx-accent-soft`, `--lx-accent-soft-hover` | accent 3, 4 | A tint of the accent |
| `--lx-accent-fg` | accent 11 | Links, text actions |
| `--lx-{s}-solid`, `--lx-{s}-on-solid`, `--lx-{s}-soft`, `--lx-{s}-fg` | status 9, label, 3, 11 | For `s` in `danger`, `success`, `warning`, `info` |

The Layer 3 tokens: `--lx-tray` and `--lx-tray-strong` (a tray's fill), `--lx-input-bg` (the hosted field),
`--lx-shadow-action` (the primary button's tinted shadow).

Status hues: danger is red, success green, warning amber, info blue. Their solids take a white label, except warning's,
which takes `#1a1a22`.

## Lullaby's default

The default palette follows the app icon (night navy, cream, horizon blue):

| | Light | Dark |
|---|---|---|
| Page (gray 1) | `#f8f6f1` cream | `#070b24` night |
| Card (`--lx-surface`) | `#ffffff` | `#10163a` |
| Text (gray 12) | `#0c1240` navy | `#f4eedf` cream |
| Solid (accent 9) and label | `#2b3fd0` with white, 7.7:1 | `#8fa2ff` with `#1a1a22`, 7.2:1 (white would be 2.4:1) |
| Links (accent 11) | `#324bc2`, 6.7:1 on the page | `#b6c4fd`, 11.4:1 on the page |
| Focus ring (accent 8) | `#5e81fc`, 3.2:1 on the page | `#6775b7`, 4.4:1 on the page |
| Strong border (gray 8) | `#8f8a7e`, 3.2:1 on the page | `#6571b4`, 4.2:1 on the page |

The greys lean warm toward cream in light and toward navy in dark. Lullaby's mark (`Logo.tsx`) keeps its icon colours
whatever the brand. The server's copy of these scales (`default_scales()` in `color.rs`) and the emails' default
colours are kept equal to the token table by tests.

## How a brand's scales are made

An operator gives a primary colour (and optionally a dark one and a grey tint). The server builds both schemes when
the brand is saved (`crates/common/src/branding/color.rs`):

1. **Step 9 is the input.** If neither label reaches 4.5:1 on it, it is moved the least distance in OKLCH lightness
   until one does (ties go darker in light, lighter in dark). The console says so.
2. **The label** on step 9 is white or `#1a1a22`, whichever contrasts more.
3. **Step 10** is step 9 a little further from the page, at least 0.03 lightness away.
4. **The other accent steps** take the input's hue at fixed lightness curves, with a share of its chroma. Step 8 is
   nudged until it reaches 3:1 on step 1, step 11 until it reaches 4.5:1 on step 2, and step 12 stays beyond step 11.
5. **The greys** take the grey tint's hue, else the accent's, at a very low chroma (0.009 in light, 0.02 in dark); a
   colourless source gives neutral greys. Step 11 is nudged to 4.5:1 on step 2, step 12 to 7:1 on step 1.
6. **The dark primary**, when none is set, is the light one if it reaches 3:1 on the dark card, else the light one
   mixed toward white until it does and a label reaches 4.5:1.

OKLCH is used because equal steps of its lightness look equal. Each layer stores its scales with the inputs they came
from; a page reuses them while the inputs still match.

## The contrast gate

Saving a brand (the deployment's, an app's or an organization's) runs the gate on the brand that would result, in
light and in dark:

| Pair | Needs |
|---|---|
| Links (accent 11) on the page | 4.5:1 |
| Links (accent 11) on the card | 4.5:1 |
| Focus ring and control edges (accent 8) on the page | 3:1 |

The page is the operator's page colour for that scheme, else grey step 1. A failure refuses the save with
`400 contrast_too_low` and `problems: [{field, message, ratio, required, suggestion}]`. When the operator's page colour
is what fails, `suggestion` is the nearest colour of the same hue, moved in lightness, that passes; the console offers
it as one click. The preview endpoint returns the same list as `gate` before anything is saved.

The button can't fail the gate: its label is picked and step 9 moved instead. The console warns, and saves, when step
9 had to move, when it is under 3:1 against the card, or when it is almost the page colour.

![A pale yellow brand: step 9 keeps its colour and takes the dark label](./images/brand-pale-1280-light.png)
