# PanelUI web (vendored: data parts only)

Source: https://panelui.dev/r/web/<name>.json (shadcn registry, docs at https://panelui.dev/docs/web), npm package
`panelui-web` 0.6.0. The copies match it line for line apart from the edits below.

Only what a console needs: `kpi.tsx` (KPI), `stat.tsx` (Stat), `rolling-number.tsx` (Rolling Number),
`range-meter.tsx` (Range Meter). Runtime: `tailwind-variants`. Nothing else is imported.

PanelUI controls (Button, Input, Select, Menu, Sheet, Tabs...) are not vendored: shadcn is the control set. Do not add
PanelUI primitives; use shadcn and the soft kit.

## Local changes

- `range-meter.tsx` lights the crest tick as well.
- `range-meter.tsx`: the label colour on a solid fill is `var(--lx-bg)` (light on the dark light-mode fills, dark on
  the bright dark-mode fills) instead of `--color-neutral-900`.
- `kpi.tsx`: the card is the soft raised card (`rounded-5`, `shadow-raised`, no border).
- `kpi.tsx`, `stat.tsx`: `bg-muted` -> `bg-fill-subtle` (see `../shadcn/UPSTREAM.md`).
- All four import `tv` from `@/lib/tw` (tailwind-variants with a merger that knows the token utilities) instead of
  `tailwind-variants`.
- The variables they read are the `--lx-*` tokens. The meter glows (`shadow-[…var(--pu-color)…]`) stay raw: they are
  in the meter's own data colour, which no token can hold (`scripts/check-design.mjs` allows them here).
- Correction: an earlier version of this note said `--success` and `--warning` were mapped in `src/index.css`; they
  were read but never defined until the design system's phase 1 (`src/styles/tokens.css` now defines them).
