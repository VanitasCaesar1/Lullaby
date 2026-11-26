# shadcn/ui (vendored, base-nova style on Base UI)

Source: https://ui.shadcn.com/r/styles/base-nova/<name>.json, as already vendored in treato-clinic
(`treato-clinic/src/components/shadcn/`, which has its own UPSTREAM.md and the history of its Soft UI edits).
Copied from the clinic on 2026-10-28 (founder: "follow our soft UI from other sites"), by hand. The shadcn CLI was
not run (repo rule).

Files (the set `treato-clinic/docs/SOFT_UI_WEB.md` lists, plus `toggle`, which `toggle-group` needs): alert, avatar,
badge, button, card, checkbox, combobox, dialog, dropdown-menu, field, input, input-group, label, popover,
radio-group, scroll-area, select, separator, sheet, skeleton, spinner, switch, table, tabs, textarea, toggle,
toggle-group, tooltip. Runtime: `@base-ui/react`, `class-variance-authority`, `tailwind-merge`, `lucide-react`.

## Local changes (against the clinic copy)

- Icons: the clinic's `@/components/icons` (Iconoir barrel) is `lucide-react` here (Check, ChevronDown, ChevronUp,
  ChevronRight, X, LoaderCircle).
- Two Tailwind names are HeroUI's until HeroUI is removed (`bg-muted` is a text colour, `bg-accent` the brand fill),
  so the shadcn classes that meant a fill are renamed: `bg-muted` -> `bg-fill-subtle` (`--surface-subtle`),
  `bg-accent` -> `bg-fill-hover` (`--surface-hover`), `text-accent-foreground` -> `text-foreground`,
  `text-primary` -> `text-primary-text` (`--primary-text`, the AA blue for text). Defined in `src/index.css`.
  After HeroUI is gone the original names can come back; do not mix both in one file.
- `button.tsx`: the default variant's shadow is `var(--shadow-action)` (the website's one-primary shadow) instead of
  the clinic's literal rgba shadow, so the file has no colour literals.
- No `PanelUIScope` or `data-panelui` attributes: the token bridge is global (`src/index.css`), so these parts work
  anywhere, including in Base UI portals.
- `--size-element-sm|md|lg` are the website's 40/44/48 control heights (`src/index.css`).

Soft look (docs in `web/SOFT_UI.md`): fields are 44px soft-tray pills with radius 16, no border; select, menu and
combobox popups are raised cards; the dialog is radius 32 with an opaque scrim; the sheet sits on the canvas; the
card is a raised 24px card with no ring; buttons are pills. Re-apply the list above after any refresh from the clinic
or upstream.

Calendar and InputOTP are not vendored (they need `react-day-picker` and `input-otp`); see `web/SOFT_UI.md`.
