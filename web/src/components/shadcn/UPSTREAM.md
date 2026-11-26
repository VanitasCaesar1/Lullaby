# shadcn/ui (vendored, base-nova style on Base UI)

Source: https://ui.shadcn.com/r/styles/base-nova/<name>.json (MIT, see `THIRD_PARTY_LICENSES.md` at the repo root),
copied by hand. The shadcn CLI is not run.

Files: alert, avatar, badge, button, card, checkbox, combobox, dialog, dropdown-menu, field, input, input-group, label,
popover, radio-group, scroll-area, select, separator, sheet, skeleton, spinner, switch, table, tabs, textarea, toggle,
toggle-group, tooltip. Runtime: `@base-ui/react`, `class-variance-authority`, `tailwind-merge`, `lucide-react`.

## Local changes

- Icons are `lucide-react` (Check, ChevronDown, ChevronUp, ChevronRight, X, LoaderCircle).
- Fill classes are renamed so they read the tokens: `bg-muted` -> `bg-fill-subtle` (`--surface-subtle`),
  `bg-accent` -> `bg-fill-hover` (`--surface-hover`), `text-accent-foreground` -> `text-foreground`,
  `text-primary` -> `text-primary-text` (`--primary-text`, the AA primary for text). Defined in `src/index.css`.
- `badge.tsx`: transitions colours and the focus ring only, not `all`.
- `button.tsx`: the default variant's shadow is `var(--shadow-action)`, so the file has no colour literals.
- The token bridge is global (`src/index.css`), so these parts work anywhere, including in Base UI portals.
- `--size-element-sm|md|lg` are the 40/44/48 control heights (`src/index.css`).

Soft look: fields are 44px soft-tray pills with radius 16, no border; select, menu and combobox popups are raised
cards; the dialog is radius 32 with an opaque scrim; the sheet sits on the canvas; the card is a raised 24px card with
no ring; buttons are pills. Re-apply the list above after any refresh from upstream.

Calendar and InputOTP are not vendored (they need `react-day-picker` and `input-otp`).
