# Accessibility

Every surface meets WCAG 2.2 AA. Most of it is built into the tokens and components, so a page that uses them gets
it; the checks below catch what a page can still get wrong.

## Rules

- Text reaches 4.5:1 against its background; controls, borders that identify a control, and focus rings reach 3:1.
- One focus style everywhere: a 2px `--lx-ring` outline at a 2px offset, on `:focus-visible` only. Don't remove it
  or draw another.
- Targets are at least 24 by 24 CSS pixels.
- Inputs and selects are at least 16px, so phones don't zoom.
- Help and error text is linked to its field with `aria-describedby`; an invalid field has `aria-invalid`.
- An error that appears after an action is announced (`role="alert"`); one present on load is not.
- `prefers-reduced-motion` is respected: nothing moves, overlays only fade.
- A group of choices is one Tab stop: `SegmentedControl` is a radio group where only the chosen segment is tabbable,
  the arrow keys move and choose (wrapping at the ends), and Home and End choose the first and last.
- Every control has an accessible name; icon-only buttons carry `aria-label`.
- The visual run's axe pass has no serious or critical violation beyond its known list.

## Contrast

- Lullaby's own tokens pass in both schemes ([Colour](./colour.md#lullabys-default)).
- A brand is checked when it is saved: links on the page and the card at 4.5:1, the focus ring and control edges on the
  page at 3:1. The button's label is picked so it reaches 4.5:1 ([the contrast gate](./colour.md#the-contrast-gate)).
- Status colours are fixed, so error and success keep their contrast whatever the brand.
- Emails replace a colour that can't be read before they send it ([Emails](./emails.md)).

## Focus

`web/src/index.css` draws the ring for every link, button, input, select, textarea, summary, `[tabindex]` and
interactive role. A field inside an input group draws it on the group. The vendored parts' own focus rings are removed.
The ring is accent step 8, which the generator and the gate keep at 3:1 or more against the page.

## Targets

Control heights are 40, 44 and 48px (`--lx-control-sm`, `-md`, `-lg`); the hosted card's fields are 52px
(`--lx-input-height`) and its full-width buttons 48px. The smallest buttons (`xs`, `icon-xs`) are 32px. Text actions and segmented items are 36px
high. The console's shell has a "Skip to content" link as its first stop.

## Errors and live regions

- `SoftField` links its help or error to the control and sets `aria-invalid` on error.
- `ErrorMessage` is an alert when it appears after an action; `live` keeps an empty alert region mounted for errors
  that arrive later. `SuccessMessage` is a polite live region.
- `Notice` is an alert when its tone is `error`, else a status.
- Skeleton presets are a status region, busy, with a label ("Loading"); the bars themselves are hidden.
- A button that is working is `aria-busy` and disabled.

## Motion

Reduced motion turns animations and transitions to 0.01ms and stops the hosted card's rise; dialogs, sheets, menus and
popovers keep a short fade without growing or sliding ([Elevation and
motion](./elevation-and-motion.md#reduced-motion)). An operator can switch motion off on the hosted pages; nobody can
switch reduced motion off.

## Language

The page's `lang` follows the hosted pages' language (`web/src/lib/i18n.ts`). The language picker names each language in
its own name, with its `lang` attribute.

## The axe pass

The visual run (`node scripts/shots.mjs --visual --check`) runs axe-core on every state, light and dark, with the
`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa` rules. A serious or critical violation fails the run unless
`web/tests/visual/axe-known.json` lists it. Today that list holds one finding: the focus guards Base UI puts around an
open dialog or sheet have no accessible name.

## Known gaps

- The checkbox is 16px; it meets the 24px target only through the spacing around it, as in a labelled row.
