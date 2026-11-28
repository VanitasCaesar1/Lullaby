# Space and radius

One space scale, one density factor and one corner model. Density and corners are operator inputs on the hosted pages;
the console and the account center always use the defaults.

## Rules

- Space comes in steps of 4: 4, 8, 12, 16, 24, 32, 40, 48, 64. Gaps between siblings use `gap`, not margins.
- Corners come from the radius steps (`rounded-1` … `rounded-6`), `rounded-full`, `rounded-control` or `rounded-mark`,
  never a raw `rounded-[…]`.
- Cards use step 5 and trays step 6.
- Buttons, segmented controls and tags are pills at the default corners.
- Inputs follow the corner factor up to 16px and never become pills, which would read as buttons.
- Checkboxes stay square-ish at every factor, so they can't be mistaken for radio buttons. Logos and app marks keep a
  fixed shape (`rounded-mark`); avatars and dots are round.
- Density changes the hosted pages only, and only by 0.9, 1 or 1.1.

## Space

| Token | Default |
|---|---|
| `--lx-space-1` | 4px |
| `--lx-space-2` | 8px |
| `--lx-space-3` | 12px |
| `--lx-space-4` | 16px |
| `--lx-space-5` | 24px |
| `--lx-space-6` | 32px |
| `--lx-space-7` | 40px |
| `--lx-space-8` | 48px |
| `--lx-space-9` | 64px |

Each is its default times `--lx-density`. The hosted frame's own spacing reads these tokens; components in the soft kit
use Tailwind's spacing utilities, which count in the same 4px (`gap-3` is 12px).

Control heights are tokens too: `--lx-control-sm` 40px, `--lx-control-md` 44px, `--lx-control-lg` 48px, each times the
density. The hosted card's fields are `--lx-input-height` (52px) and a `Card`'s padding is `--lx-card-padding` (18px),
both times the density.

## Density

| `density` | Factor | Effect |
|---|---|---|
| `compact` | 0.9 | Tighter card padding, smaller fields and buttons |
| `default` | 1 | |
| `comfortable` | 1.1 | Roomier |

The frame sets the factor from `data-density`, and it multiplies the space tokens, the control heights, the card's
padding and the 52px field. The console and the account center are always 1.

## Radius

Six steps, each its default times `--lx-radius-factor`, plus fixed shapes:

| Token | Default | Square (0.34) | Subtle (0.58) | Rounded (1) | Pill (1.17) |
|---|---|---|---|---|---|
| `--lx-radius-1` | 4px | 1.4 | 2.3 | 4 | 4.7 |
| `--lx-radius-2` | 8px | 2.7 | 4.6 | 8 | 9.4 |
| `--lx-radius-3` | 12px | 4.1 | 7.0 | 12 | 14.0 |
| `--lx-radius-4` | 16px | 5.4 | 9.3 | 16 | 18.7 |
| `--lx-radius-5` | 24px | 8.2 | 13.9 | 24 | 28.1 |
| `--lx-radius-6` | 28px | 9.5 | 16.2 | 28 | 32.8 |
| `--lx-radius-control` | 14px | 4.8 | 8.1 | 14 | 16 (capped) |
| `--lx-radius-full` | 9999px | | | | |
| `--lx-radius-mark` | 10px, fixed | | | | |

The `corners` input maps to the factor (`Corners::radius_factor` in `crates/common/src/branding.rs`; the frame's CSS
sets the same values from `data-corners`). Rounded is the default and the soft look. Emails use their own corner: step
3 times the factor, at most 12px ([Emails](./emails.md)).

## How each component reads the factor

| Component | Radius | At square and subtle | At rounded and pill |
|---|---|---|---|
| `Card`, `CardSkeleton`, `SoftList`, `Notice`, `ErrorMessage` (block), `EmptyState`, the hosted card | step 5 | follows the factor | follows the factor |
| `Tray` | step 6 | follows the factor | follows the factor |
| The hosted card's fields | `--lx-radius-control` | follows the factor | 14px, 16px |
| Console fields: `Input`, `Textarea`, `Select` trigger, `InputGroup`, `CopyValue` | `rounded-control` | (factor 1) | 14px |
| Select, menu, combobox and popover popups; toggles | step 5 | (factor 1) | 24px |
| Menu and select items | step 4 | (factor 1) | 16px |
| Dialog | step 6 | (factor 1) | 28px |
| The hosted card's buttons | `--lx-radius-button` | the field's corner | pill |
| `Keycap` | step 2 | follows the factor | follows the factor |
| Checkbox | step 1 | 1.4px, 2.3px | 4px, 4.7px |
| Console buttons, `SegmentedControl`, `TintTag`, filter toggles | `rounded-full` | pill | pill |
| Logo and app mark | `--lx-radius-mark` | 10px | 10px |
| Avatars, status dots, meters | `rounded-full` | round | round |

The vendored shadcn parts use the same tokens: `rounded-control` for fields and the radius steps for everything
else (`UPSTREAM.md` lists them). Tailwind's own `rounded-xl` … `rounded-3xl` stay defined for the pages that still use
them; new code uses the steps.

The hosted card and the logo icon also ask for continuous corners (`corner-shape: squircle`); browsers without it draw
the ordinary radius.
