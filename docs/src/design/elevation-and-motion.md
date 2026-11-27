# Elevation and motion

Four elevation roles, and motion from three durations and two easings. Both are tokens in
`web/scripts/gen-tokens.mjs`; the overlays' transitions are in `web/src/index.css`.

## Rules

- Elevation has four roles: `flat`, `raised`, `popover` and `dialog`. Use the role's shadow utility
  (`shadow-raised`, `shadow-popover`, `shadow-dialog`), never a raw `shadow-[…]`.
- In dark mode, height is a lighter surface, not a heavier shadow.
- Motion uses the tokens: `--lx-duration-fast` (120ms), `--lx-duration-base` (200ms), `--lx-duration-slow` (320ms),
  `--lx-ease-standard` and `--lx-ease-out` for anything entering.
- Exits take about 70% of the enter time (`--lx-duration-exit`).
- Nothing someone tapped eases in; nothing grows from zero (overlays start at 96–97%).
- No motion nobody caused: no decorative animation on the hosted pages, and nothing loops except a skeleton's pulse
  and a spinner.
- Overlays animate from Base UI's `data-starting-style` and `data-ending-style`. No motion library, and no
  `tw-animate-css`.
- `prefers-reduced-motion` turns movement off. An operator may switch the hosted pages' motion off, never speed it up.

## Elevation

| Role | Utility | Used by |
|---|---|---|
| `flat` | none | `Card elevation="flush"` (a hairline instead), sections on the canvas, the hosted card when the brand is `flush` |
| `raised` | `shadow-raised` | `Card`, `CardSkeleton`, `SoftList`, tables, `Keycap`, outline buttons, select triggers |
| `popover` | `shadow-popover` | Popovers, menus, selects, comboboxes |
| `dialog` | `shadow-dialog` | Dialogs over `--lx-overlay` at 55%; sheets, on the canvas colour, over it at 10% with a slight blur |

Two more shadows serve one job each: `shadow-inset` recesses a tray, a segmented control's track and a meter's track;
`shadow-action` gives the primary button a faint shadow in its own colour.

In light, shadows are navy at 6–16% opacity. In dark they are black and only separate; the surface carries the
height: the page `#070b24`, cards `#10163a`, popovers and dialogs `#141b44`. A raised card has no border in dark mode.

The hosted card has its own shadow: a 1px edge, a soft drop in the brand's ink, and an inset hairline. With
`elevation = "flush"` it keeps only an inset hairline in `--lx-border-interactive`, for a card embedded on the
operator's own background.

## Motion

| Token | Value | For |
|---|---|---|
| `--lx-duration-fast` | 120ms | Press, hover, field borders, popovers and menus |
| `--lx-duration-base` | 200ms | Dialogs and scrims in, step changes, the keyframe utilities |
| `--lx-duration-slow` | 320ms | Sheets in |
| `--lx-duration-exit` | 140ms (70% of base) | Every overlay leaving |
| `--lx-ease-standard` | `cubic-bezier(0.2, 0, 0, 1)` | Moves between two resting states |
| `--lx-ease-out` | `cubic-bezier(0.23, 1, 0.32, 1)` | Anything entering |

The keyframe utilities `animate-fade-in`, `animate-fade-up`, `animate-scale-in`, `animate-slide-left` and
`animate-slide-right` run at `--lx-duration-base` with `--lx-ease-out`. The hosted card rises once when the page
loads, from 40% opacity and 8px down, never from fully transparent, so it shows even when the animation doesn't run.
A button moves down 1px while pressed.

## Overlays

Base UI marks an opening popup with `data-starting-style` and a closing one with `data-ending-style`, and waits for the
transition before it unmounts. `index.css` styles both:

| Overlay | Enters | Leaves |
|---|---|---|
| Dialog and sheet scrim | fades in, base | fades out, exit |
| Dialog | fades in and grows from 96%, base | the reverse, exit |
| Popover, menu, select, combobox, tooltip | fades in and grows from 97% at its anchor, fast | the reverse, exit |
| Sheet | fades in and slides 40px from its edge, slow | the reverse, exit |

Dialogs and sheets close on Escape and on a click outside, and return focus to what opened them (Base UI does this).

## Reduced motion

With `prefers-reduced-motion: reduce`:

- `--lx-duration-fast` becomes 0 and `--lx-duration-slow` becomes the base duration;
- every animation and transition runs in 0.01ms, and scrolling is instant;
- overlays keep a short fade, but don't grow or slide;
- the hosted card doesn't rise.

## Motion off

An operator's `motion = "off"` sets every duration on the hosted frame to 0 and stops the frame's animations. It can't
make anything faster, and the visitor's reduced-motion setting wins either way.
