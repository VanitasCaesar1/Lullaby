# Type

One type scale with named steps. Each step sets a size, a line height and, from `title-sm` up, a tighter letter
spacing. The steps are Tailwind utilities (`text-caption` … `text-display`), generated from the token table in
`web/scripts/gen-tokens.mjs`.

## Rules

- Use a step, never a raw size: `text-body`, not `text-[15px]`. `npm run check:design` names the step for a raw size.
- Body text is 15px (`body`). Nothing smaller than 12px (`caption`).
- Every input and select is 16px (`input`) at every width, so phones never zoom into a field: the vendored `Input`,
  `Textarea`, `Select` trigger and `InputGroup` control draw at `text-input`.
- Weights: 400 for body text, 500 for field labels, list titles and buttons, 600 for titles. No 300 and no 700.
- Headings and short lines wrap balanced (`text-balance`); paragraphs under a step wrap pretty (`text-pretty`).
- Numbers that change or line up (counts, dates in tables, meters, tags) use tabular figures (`tabular-nums`).
- Manrope everywhere Lullaby speaks for itself. The operator's font applies to hosted pages and emails only.

## The scale

| Utility | Size / line height | Tracking | Use |
|---|---|---|---|
| `text-caption` | 12 / 16 | | Timestamps, tags, table meta, "Powered by" |
| `text-label` | 13 / 18 | | Field help and errors, section footnotes, table headers, pager text |
| `text-body-sm` | 14 / 20 | | Field labels, secondary text, list row detail, dialog body |
| `text-body` | 15 / 22 | | Default text, console and account |
| `text-input` | 16 / 24 | | Inputs, textareas and select triggers |
| `text-title-sm` | 18 / 24 | −0.01em | Section and card titles, empty states |
| `text-title` | 22 / 28 | −0.01em | Console and account page titles (`SoftPageHeader`), dialog titles |
| `text-heading` | 26 / 32 | −0.02em | The hosted card's heading (`CardHeader`) |
| `text-display` | 32 / 38 | −0.02em | Empty-state and handoff moments only |

When moving a raw size to a step: 12 is `caption`, 13 `label`, 14 `body-sm`, 15 `body`, 16 `input`, 18 `title-sm`, 22
`title`, 26 `heading`, 32 `display`.

## Where each step is used

| Component | Steps |
|---|---|
| `SoftPageHeader` | title at `title` 600, one line under it at `body-sm` |
| `SoftSection` | title at `title-sm` 600, footnote at `label` |
| `CardHeader` (hosted) | heading at `heading` 600, subtitle at `body` |
| `CardTitleRow` | title at `title-sm` 600, subtitle at `label` |
| `SoftField` | label at `body-sm` 500, help and error at `label` |
| `DialogTitle` (`ConfirmDialog`, `FormDialog` and every dialog) | title at `title` 600, body at `body-sm` |
| `EmptyState` | title at `title-sm` 600 (`body` when compact), line at `body-sm` |
| `TintTag` | `caption` 600 |
| Tables | header at `label` 500, cells at `body` |
| `Button` | 14px 500; the hosted card's full-width buttons 15.2px (0.95rem) |
| `Input`, `Textarea`, `Select` trigger | `input` (16px) |

## Fonts

- **Manrope** (variable, bundled with the web app: `@fontsource-variable/manrope`) is the default:
  `"Manrope Variable", "Avenir Next", "Segoe UI", system-ui, sans-serif`.
- **The operator's font** replaces `--font-sans` on the hosted frame only (`frame_vars` sets it). The choices are
  Manrope, the platform's UI font, humanist, geometric, serif, rounded and monospace stacks of fonts the visitor's
  device already has, or an uploaded WOFF or WOFF2 file. No font is ever loaded from a third party.
- **Codes** in emails use a monospace stack; on the hosted pages the code field uses the brand's font.
