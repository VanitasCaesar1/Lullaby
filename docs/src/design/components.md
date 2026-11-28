# Components

One component per job. The soft kit (`web/src/components/soft/soft-kit.tsx`) holds the surfaces and layout parts;
`ErrorMessage` (`web/src/components/feedback/ErrorMessage.tsx`) shows errors; `ConfirmDialog` and `useConfirm`
(`web/src/components/dashboard/shared.tsx`) confirm; the vendored shadcn parts (`web/src/components/shadcn/`) are the
controls. Each entry gives the job, the anatomy, the states and the tokens it reads.

## Rules

- Use the one component for the job: `Card` and `Tray` for surfaces, `EmptyState` for nothing-here-yet,
  `SegmentedControl` to choose one of a few, `ErrorMessage` for errors, `ConfirmDialog` (or `useConfirm`) to confirm,
  the `Skeleton` presets to load a region, `Button loading` for an action in progress, `SoftField` for a labelled field.
- `Tabs` is for real tab panels only; a choice between a few views or filters is a `SegmentedControl`.
- A page title is `SoftPageHeader`; a hosted card's heading is `CardHeader`.
- `SoftCard` and `SoftEmpty` are aliases of `Card` and `EmptyState` for one release; don't use them in new code.
- The shadcn parts are restyled to read the tokens; re-apply `UPSTREAM.md`'s list after any refresh from upstream.
- Console data parts (KPIs, stats, rolling numbers, range meters) come from `web/src/components/panelui/`; nothing
  else is added from that library.
- Toasts go through `web/src/lib/toast.ts`; pages sit in the shell (`ConsoleLayout`, `AccountLayout`) and never rebuild
  its chrome.

## Card and Tray

**Job.** `Card` is a surface for one thing; `Tray` is the recessed group that holds raised cards or rows.

**Anatomy.** `Card`: a `div` with `--lx-card-padding` (18px, times the density). `Tray`: a `div` with 10px padding and an inset shadow.

**States.** `Card` has `elevation`: `raised` (the default: tone and shadow, no border) or `flush` (a hairline, for a
card inside a card or on a coloured page). It carries `data-elevation`.

**Tokens.** `Card`: `--lx-surface`, radius step 5, `shadow-raised` (flush: a 1px inset ring in `--lx-border`).
`Tray`: `--lx-tray`, radius step 6, `shadow-inset`.

## CardHeader and CardTitleRow

**Job.** `CardHeader` is the heading of a hosted card (sign-in, consent, a status page). `CardTitleRow` is the title
row inside a console or account card.

**Anatomy.** `CardHeader`: an optional logo or icon, the heading (`h1`), one quiet line; centred, with the public parts
`card-header`, `logo`, `title` and `subtitle`. `CardTitleRow`: a title (`h3`), an optional one-line subtitle, and an
optional action on the right.

**States.** `CardHeader` takes `role="alert"` for a heading that reports a failure as the page appears, and `state`
(`success` or `error`) for a card that reports an outcome: it sets `data-lx-state` on `card-header` (`StatusCard`,
the app handoff's signed-in view).

**Tokens.** `CardHeader`: `text-heading` 600 in `--lx-fg`, subtitle `text-body` in `--lx-fg-muted`, balanced wrapping.
`CardTitleRow`: `text-title-sm` 600, subtitle `text-label` in `--lx-fg-muted`.

## EmptyState

**Job.** Nothing here yet: one line of what this place holds, and the action that fills it. It never repeats the
control above it.

**Anatomy.** A title, an optional line (at most 28rem wide), optional actions; centred. Public part `empty`.

**States.** `compact` for inside a list, a card or a field: less padding, and the title at `text-body`.

**Tokens.** Title `text-title-sm` 600, line `text-body-sm` in `--lx-fg-muted`, radius step 5.

![An empty list in the console](./images/console-empty-1280-light.png)

## SegmentedControl

**Job.** Choose one of a few (a view, a filter, a method).

**Anatomy.** A `radiogroup` with an accessible `label`; one `radio` button per item, with an optional `title`.

**States.** Chosen (`aria-checked`): a solid pill. Rest: muted text. Hover: the hover tint and full ink.

**Keyboard.** One Tab stop: only the chosen segment is tabbable (the first when none is). Arrow Right and Down move
to the next segment and choose it, Arrow Left and Up the previous, wrapping at the ends; Home and End choose the first
and last.

**Tokens.** Track `--lx-tray` with `shadow-inset`, `rounded-full`; segments 36px high, `text-body-sm` 600; chosen
`--lx-solid` with `--lx-on-solid`; rest `--lx-fg-muted`; hover `--lx-hover`.

**Fill.** With `fill` the track takes the full width and the segments share it equally. Where the labels don't fit
on one row, the segments wrap onto a second row (the track turns `rounded-5`), never inside a label. The step-up
choice ("Authenticator / Passkey / SMS or email") uses it, so it fits a dialog at 390px.

## ErrorMessage and SuccessMessage

**Job.** The one way to show an error, and its success twin.

**Anatomy.** `ErrorMessage` has two forms:
- **Block** (the default): a tinted card for an error about a whole form, step or action.
- **Inline** (`inline`): one line under a field. Give it an `id` and point the field's `aria-describedby` at it;
  `SoftField` does both.

Public part `error`. `SuccessMessage` is a block in the success tint, with `data-lx-state="success"`.

**States.**
- `alert` (default for the block): `role="alert"`, for an error that appears after an action (a submit, a click).
- `alert={false}`: an error already there when the page loads, or under a field being typed in. Inline errors are
  never alerts.
- `live`: keeps an empty alert region mounted, so an error that arrives later is announced even where a screen reader
  ignores newly inserted alerts.
- `SuccessMessage` is a polite live region, always mounted, announced when it fills.

**Tokens.** Block: `--lx-danger-soft` with `--lx-danger-fg`, `text-body-sm` 500, radius step 5. Inline: `text-label`
in `--lx-danger-fg`. Success: `--lx-success-soft` with `--lx-success-fg`.

![An error on the hosted card at phone width](./images/signin-error-390-light.png)

## ConfirmDialog and useConfirm

**Job.** Confirm a destructive or consequential action, with an optional step-up proof.

**Anatomy.** A dialog: the title, the body (what happens and what it costs), the step-up fields when asked, an
`ErrorMessage`, then **Cancel** and the confirm button.

**Props and states.**
- `confirmLabel` is the action's own verb ("Delete user"), never "OK".
- `danger` (default on) gives the confirm button the destructive tone.
- `pending`: the confirm button is `loading`, Cancel is disabled, and Escape or a click outside does nothing.
- `confirmDisabled` holds the button until what the dialog asks for is filled in.
- `stepUp` names a purpose the server guards: the dialog asks the person to prove it is them (authenticator code,
  passkey, a backup code where `stepUpBackupCode` allows it, or a code by SMS or email; never a password) and calls
  `onConfirm(proof)`. Send the proof with the action as `X-Lullaby-Step-Up` (`stepUpHeaders(proof)`).
- `useConfirm()` returns `{ confirm, dialog }`: render `dialog` once, then `await confirm({ title, description,
  confirmLabel, destructive })`. It resolves true on the confirm button and false on Cancel, Escape or a click outside.
  A confirmation the server guards uses `ConfirmDialog` with `stepUp` directly.
- `FormDialog` is the same frame around a form: its submit hands `mintProof` to the page, which checks the form first
  and mints the proof last, so a refused form doesn't spend a code.

**Tokens.** The shadcn `Dialog`: `--lx-surface-raised`, radius step 6, `shadow-dialog`, over `--lx-overlay` at 55%.
Title `text-title` 600 (`DialogTitle`'s own); body `text-body-sm` in `--lx-fg-muted`.

![A destructive confirmation with step-up, dark](./images/console-dialog-1280-dark.png)

## Skeleton, ListSkeleton and CardSkeleton

**Job.** The loading state of a region whose layout is known.

**Anatomy.**
- `Skeleton`: one bar, hidden from assistive technology, public part `skeleton`.
- `ListSkeleton`: `rows` bars (default 5) 56px high, the height of a table row.
- `CardSkeleton`: a card with a title bar and `lines` lines (default 3), the last at two-thirds width.

The presets are `role="status"` with `aria-busy` and an accessible `label` (default "Loading").

**States.** The bars pulse; under reduced motion they are still.

**Tokens.** `--lx-skeleton`, radius step 5 (lines `rounded-full`); `CardSkeleton` is a `Card`.

![The console's list while it loads](./images/console-skeleton-1280-light.png)

## Button

**Job.** An action. One primary per view.

**Variants.** `default` (the primary: solid accent), `outline` (a raised surface), `secondary` (a grey fill), `ghost`,
`destructive` (the danger tint with danger text) and `link`. Sizes `xs` (32px), `sm` (40px), `default` (44px), `lg`
(48px) and the matching square `icon` sizes.

**States.**
- `loading`: the request this button started is running. The button is disabled and `aria-busy`, a spinner takes
  the place of its icon, and the label stays, so the width doesn't change.
- Disabled: 50% opacity, no pointer events.
- Pressed: 1px down.

On the hosted card every button carries `data-lx-part="button"`, `data-lx-variant` (`primary`, `secondary`, `ghost`
or `link`) and `data-lx-state` (`loading` or `disabled`).

**Tokens.** Primary `--lx-solid` with `--lx-on-solid`, hover `--lx-solid-hover`, `shadow-action`; `rounded-full`
(the hosted card: `--lx-radius-button`); 14px 500.

## SoftField and Field

**Job.** A labelled form field: label, the control, then help or the error.

**Anatomy.** Public parts `field`, `label`, the control, then `hint` or `error`. `SoftField` wraps any control (Input,
Textarea, Select). `Field` (`dashboard/shared.tsx`) wraps `SoftField` and gives a single child the `id` the label
points at.

**States.** With `error`, the error replaces the help, the control gets `aria-invalid` and the field
`data-lx-state="error"`. The help or the error is linked to the control through `aria-describedby`. `required` adds a
danger asterisk after the label.

**Tokens.** Label `text-body-sm` 500 in `--lx-fg`; help `text-label` in `--lx-fg-muted`; error as `ErrorMessage`
inline.

## Other soft kit parts

| Part | Job |
|---|---|
| `SoftPage` | The page body: flat canvas, page padding, 28px between sections |
| `SoftPageHeader` | The page title row: back chevron, title, one line, controls on the right ([Patterns](./patterns.md#page-headers)) |
| `SoftSection` | A titled section with an action and a footnote for explanations |
| `SoftList`, `SoftListRow` | Rows on one raised card, split by hairlines; a navigation or settings row. `stack` moves the action under the title where the row is too narrow for both, and the title wraps instead of cutting off |
| `SoftRows` | Receipt rows: label left, value right in tabular figures |
| `Notice` | A status or a gate: tinted card, title, one line, the way out (`info`, `positive`, `warning`, `error`) |
| `TintTag`, `StatusDot` | A state as a small tinted pill, or a dot with its word |
| `TextAction` | A text button in the accent, for a section or card link |
| `SoftMeter`, `Sparkline` | A labelled meter; a daily series |
| `Keycap` | A raised key |

## Shell, toasts and data parts

- **Shell:** `web/src/components/shell/AppShell.tsx` (`ConsoleLayout` 1200px wide, `AccountLayout` 880px): sidebar, top
  bar and page frame on the flat canvas, with a skip link. Pages render `SoftPage` and `SoftPageHeader` inside it.
- **Toasts:** `toast.success(…)`, `toast.error(…)` or `toast(message, { action })` from `web/src/lib/toast.ts`,
  rendered by `ToastHost`.
- **Data parts:** `kpi`, `stat`, `rolling-number` and `range-meter`, vendored in `web/src/components/panelui/` (see
  its `UPSTREAM.md`), for the console's overview and the like.

## shadcn primitives

Vendored from shadcn/ui's Base UI style, copied by hand and restyled to read the tokens; local changes are listed in
`web/src/components/shadcn/UPSTREAM.md`. The parts: alert, avatar, badge, button, card, checkbox, combobox, dialog,
dropdown-menu, field, input, input-group, label, popover, radio-group, scroll-area, select, separator, sheet, skeleton,
spinner, switch, table, tabs, textarea, toggle, toggle-group and tooltip. Use the soft kit's `Card`, `Skeleton` and
`Notice` rather than the shadcn `card`, `skeleton` and `alert`.

What the restyling changed:

- Fills, text and borders read the semantic tokens through Tailwind colours mapped in `web/src/index.css`
  (`bg-primary` is `--lx-solid`, `text-muted-foreground` is `--lx-fg-muted`, `bg-overlay` is `--lx-overlay`).
- Sizes, corners and shadows are the scales: fields (`input`, `textarea`, the `select` trigger, `input-group`, the
  combobox chips) are `text-input` with `rounded-control`; popups, menus and the rest use the radius steps. The parts'
  own focus rings are removed in favour of the one focus style.
- Overlay animations come from `data-starting-style` and `data-ending-style`.
- The active tab's label is `--lx-on-solid`, so a pale accent stays readable.
- `input` carries `data-lx-part="input"` and `data-lx-state` (`error` when invalid, `disabled`); in an input group the
  group's box is the `input` part.
