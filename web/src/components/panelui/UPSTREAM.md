# PanelUI web (vendored: data parts only)

Source: https://panelui.dev/r/web/<name>.json (shadcn registry, docs at https://panelui.dev/docs/web), through
the copies in `treato-clinic/src/components/panelui/` (which has the version check, the registry ETags and the
clinic's own edits; read its UPSTREAM.md before refreshing). Copied from the clinic on 2026-10-28.
The npm package `panelui-web` is at 0.6.0 and the clinic copies match it line for line apart from the edits below.

Only what a console needs: `kpi.tsx` (KPI), `stat.tsx` (Stat), `rolling-number.tsx` (Rolling Number),
`range-meter.tsx` (Range Meter). Runtime: `tailwind-variants`. Nothing else is imported.

Per the clinic rule (docs/SOFT_UI_WEB.md), PanelUI controls (Button, Input, Select, Menu, Sheet, Tabs...) are not
vendored: shadcn is the control set. Do not add PanelUI primitives; use shadcn and the soft kit.

## Local changes

- Clinic edit kept: `range-meter.tsx` lights the crest tick as well.
- `range-meter.tsx`: the label colour on a solid fill is `var(--surface-canvas)` (light on the dark light-mode fills,
  dark on the bright dark-mode fills) instead of `--color-neutral-900`.
- `kpi.tsx`: the card is the soft raised card (radius 24, `--shadow-raised`, no border).
- `kpi.tsx`, `stat.tsx`: `bg-muted` -> `bg-fill-subtle` (see `../shadcn/UPSTREAM.md`).
- The raw variables these read (`--primary`, `--primary-foreground`, `--info`, `--success`, `--warning`,
  `--destructive`) are mapped to the website tokens in `src/index.css`.
