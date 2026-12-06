# Lullaby design system

*   **Author:** Chakravarthi Chintapatla (with Claude)
*   **Status:** Approved (founder, 27 Nov 2026)
*   **Date:** 2026-11-27

--------------------------------------------------------------------------------

## Overview

Lullaby is a sign-in product that other companies put their name on. Every page it serves has two owners:
- Lullaby decides its structure, behaviour and safety.
- The operator decides how it looks within limits Lullaby sets.

A design system for Lullaby is therefore two things at once:
1. **The rules Lullaby's own surfaces follow:** the hosted sign-in pages, the account center, the admin console and
   the emails. They look like one product, in Lullaby's "soft" identity: Manrope, pill-shaped controls, rounded trays,
   generous spacing and quiet colour.
2. **The contract an operator brands against.** A small set of inputs (accent colour, grey tint, background, corner
   factor, density, font, logos, layout) from which Lullaby derives every colour, radius and size. A brand can change how
   a page looks; it can't break its contrast, hide its security text or rearrange its parts.

This is how WorkOS (Radix Themes under AuthKit), Clerk (the appearance API) and Stripe (Elements' appearance API) work:
- one token model with roles for every value;
- a few customer inputs and everything else derived;
- fixed component anatomy;
- a public, versioned set of part names for custom CSS.

The system lives in three places:
- **Code:** tokens, components and lint rules in `web/` and `crates/common/src/branding/`.
- **Lullaby's docs:** a new "Design system" section that operators and contributors read.
- **Checks** that fail the build when the code drifts from it.

## The Problem

Lullaby already has a token file, a shared component kit and a branding layer. What it doesn't have is a system:

- **No type scale.** 452 font sizes are typed by hand in 11 sizes, and the hosted heading is copied in five places.
  Nothing decides what a "title" or a "caption" is.
- **The same job is done several ways.**
  - Errors are shown by five different components; confirmations go through two systems, and re-authentication through
    two more.
  - Skeletons come in three styles, segmented controls in three and cards in six, with corner radii from 20 to 28px.
  - Each was right where it was written. Together they make the product feel assembled rather than designed.
- **Tokens are silently broken.**
  - `--success`, `--warning` and two radius tokens are used but never defined.
  - Dialog and popover animations never run, because a dependency is missing.
  - A tab hard-codes white text on the brand colour, so a pale brand makes it unreadable.
  - Lullaby's own default dark-mode button fails its own contrast check (4.39:1 against 4.5:1).
- **Emails and server-rendered pages look like another product.**
  - Apple blue instead of Lullaby's default, a different font, 6px buttons, Title Case labels.
  - Emails have no dark mode and a footer that fails contrast; the consent page has a gradient background.
  - These are the pages a customer's users see first.
- **The admin console wears the customer's brand.** The deployment's colour recolours the operator's own console, so an
  operator looking at a pink console can't tell Lullaby's controls from a preview of their brand. WorkOS and Clerk both
  keep their dashboards neutral.
- **Branding has no stated contract.**
  - Operators can set colours, corners, fonts, layouts and custom CSS, but nothing says which parts of a page are stable
    to target, what a brand can never change, or how a value is derived.
  - Each new branding feature has been a one-off.
- **Nothing is enforced.** The rules live in an agent skill file (with an outdated copy) that no lint, test or check
  reads, so every change can drift.

## Goals

1.  **One visual language across every surface.** The hosted pages, account center, console, emails and
    server-rendered pages use the same tokens, type scale, corner model and component anatomy. Each surface's
    differences are written down.
2.  **A complete, named token model.**
    - 12-step scales for the accent, the grey and three fixed status hues (danger, success, warning).
    - Semantic tokens with one job each over those scales.
    - Fixed type, space, radius, elevation and motion scales.
    - Every value in the UI comes from a token; no raw sizes or colours in components.
3.  **A small, derived brand contract.**
    - Operators set about eight inputs per deployment, app and organization, layered field by field.
    - Lullaby derives every scale on the server and stores the result, so web pages and emails render the same colours.
    - Contrast is enforced when a brand is saved: at least 4.5:1 for text and 3:1 for controls and focus rings, with
      the label colour on a brand fill chosen automatically.
4.  **One component per job.** One error display, one confirmation (with optional step-up), one skeleton family, one
    card, one segmented control. Each is documented with its anatomy and states.
5.  **A public, versioned customisation surface.**
    - The sign-in card has a fixed anatomy, with stable `data-lx-part` and `data-lx-state` names.
    - Custom CSS may target only those names, inside its own cascade layer.
    - Security text, the domain and passkey prompts can't be hidden.
    - A part name is deprecated for one major version before it goes.
6.  **A neutral console.** The admin console always wears Lullaby's own theme. A customer's brand appears only as their
    logo and in the branding preview.
7.  **Written rules for content and voice:**
    - a glossary (sign in, never login);
    - message shapes ("Couldn't …", one wording per message);
    - every hosted page translated in English and Hindi (the founder dropped Spanish on 27 Nov 2026).
8.  **Enforced, not advisory.**
    - Lint rules and a token check fail the build on raw sizes, hex colours, undefined variables and white-on-brand
      text.
    - Screenshot tests cover the main states in light and dark.
    - The agent skill file is generated from the docs, so there is one source of truth.
9.  **Accessible by default.** WCAG 2.2 AA everywhere:
    - one focus ring style;
    - 24px minimum targets;
    - inputs at 16px or larger (no zoom on phones);
    - reduced motion respected;
    - help and error text linked to their fields.

## Non-Goals

*   **A new visual identity.** The founder chose to keep Lullaby's soft look; this work makes it consistent, not
    different.
*   **A published component library for customers.** Operators brand Lullaby's pages; they don't import Lullaby's React
    components into their own apps. Embeddable components can follow later on the same tokens.
*   **Full page templates.** No Liquid or HTML templates in the style of Auth0. The page around the sign-in card stays
    Lullaby's, with the layout options it already has.
*   **Customer-editable status colours.** Danger, success and warning are fixed, so a brand can never make an error look
    like a success.
*   **Translating the console and account center.** They stay English for now; hosted pages and emails are translated.
*   **Native mobile components.** Native apps draw their own screens; this system covers Lullaby's web and email
    surfaces.

## Open Questions

Settled by the approved Technical Plan (27 Nov):
- Custom CSS: Clerk-style public parts with a deny list.
- Emails: accent, logo, font and capped corners.
- Colour: OKLCH scales generated on the server and stored.
- Order of work: five phases.

None remain.

## Critical User Journeys (CUJs)

### CUJ 1: An operator brands their sign-in page

*   **Given**: a new Lullaby deployment.
*   **When**: the operator sets a pale yellow accent, a 12px corner factor and their logo in the console.
*   **Then**:
    - The preview and live pages derive hover, borders, focus ring and button label from that accent.
    - The button label is dark, because white on pale yellow fails contrast.
    - Every corner follows the factor, except that checkboxes and code cells stay square-ish.
    - The operator's console stays in Lullaby's own colours.

### CUJ 2: A brand that would fail contrast

*   **Given**: the branding page.
*   **When**: the operator picks a link colour that reaches 2.6:1 against the card.
*   **Then**: saving is refused with the measured ratio and the nearest colour that passes, offered as one click.

### CUJ 3: A contributor adds a page to the console

*   **Given**: a new console page.
*   **When**: the contributor writes `text-[15px]`, a hex colour or a hand-made card.
*   **Then**: lint fails and names the type step, token or component to use instead. The page reaches review already
    consistent.

### CUJ 4: An end user gets a sign-in email

*   **Given**: a branded deployment and a reader in dark mode.
*   **When**: the user gets their sign-in code.
*   **Then**: the email uses the deployment's accent, font stack and logo, in Lullaby's email layout. Its buttons are in
    sentence case, it reads in dark mode, and its plain-text version carries the same code.

### CUJ 5: Custom CSS survives an upgrade

*   **Given**: an operator's custom CSS that targets `[data-lx-part="card-header"]`.
*   **When**: Lullaby ships a new minor version.
*   **Then**: the CSS still applies. A part that is to be renamed keeps working for one major version and is flagged in
    the console's branding page.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### The shape

```text
 Operator inputs (per deployment → app → organization, field by field; null = inherit)
   accent · grey tint · background · radius factor · density · font · logos · layout · color scheme
        │
        ▼  crates/common/src/branding/  (Rust, one implementation)
 Derivation: OKLCH 12-step scales (+ alpha) for accent and grey · on-solid label pick · contrast gate
        │                                   │
        ▼                                   ▼
 Resolved brand (stored, versioned)     Email tokens (solid hex subset)
        │                                   │
        ▼                                   ▼
 Hosted pages: CSS variables on the     email.rs layout: inline styles
 sign-in frame only                     from the same resolved values
        │
        ▼
 Layer 1  scales      --lx-accent-1…12, --lx-gray-1…12, --lx-red/green/amber/blue-1…12 (fixed)
 Layer 2  semantics   --lx-bg, --lx-surface, --lx-fg, --lx-border, --lx-ring, --lx-solid, --lx-danger-fg …
 Layer 3  components  only where a component needs its own (--lx-input-height, --lx-card-padding)
        │
        ▼
 Components (soft kit + shadcn) read Layer 2 only  ──  lint fails on anything else
```

The console and account center never read the operator's inputs. They use Lullaby's own resolved brand, the soft
default, so an operator always knows they're in Lullaby. The only exceptions are the operator's logo in the console
header and the branding preview pane, which renders the frame with the operator's brand.

### 1. Colour

**Scales, the Radix model.** Each hue is a 12-step scale with an alpha twin. Every step has one job:

| Step | Job |
|---|---|
| 1 | Page background |
| 2 | Subtle background: trays, sunken areas |
| 3 / 4 / 5 | Component background: rest / hover / pressed or selected |
| 6 | Border of non-interactive things: dividers, card edges |
| 7 | Border of interactive things: inputs, outline buttons |
| 8 | Strong border and the focus ring |
| 9 | Solid fill (buttons, the brand colour itself) |
| 10 | Solid fill on hover |
| 11 | Low-contrast text in the hue: links, tags |
| 12 | High-contrast text |

**Generation.** The accent and grey scales are generated on the server in OKLCH from the operator's colour. The input
colour becomes step 9; the other steps follow fixed lightness and chroma curves for light and dark, as Radix's custom
palette tool does.
- **Grey:** taken from the accent's hue at very low chroma ("tinted toward the accent"), unless the operator sets a grey
  tint.
- **Status scales:** danger (red), success (green), warning (amber) and info (blue) are fixed Radix scales. They are
  never derived from the brand.
- **Where it lives:** the generator extends `crates/common/src/branding/color.rs`, which already does the colour maths.
  Its output is stored with the brand, so web pages and emails use identical colours. The web preview calls the same
  endpoint rather than re-implementing the maths in TypeScript.

**The contrast gate**, run on save, per scheme:
- The label on step 9 is chosen automatically, white or step-12-dark, whichever reaches at least 4.5:1. If neither
  does, step 9 is darkened (light scheme) or lightened (dark scheme) until one does, and the change is shown.
- Step 11 on step 2 must reach 4.5:1; step 8 on step 1 must reach 3:1 (focus ring and control edges). Otherwise save is
  refused, with the measured ratio and a one-click nearest colour that passes.
- **Lullaby's own default (27 Nov 2026), from the app icon.** The founder chose the sleeping-keyhole icon (night navy,
  cream, horizon blue), and the default palette follows it. Light: cream paper canvas `#f8f6f1`, navy ink `#0c1240`,
  horizon-blue solid `#2b3fd0` with a white label (7.7:1). Dark: night canvas `#070b24`, card `#10163a`, cream ink
  `#f4eedf`, a pale blue solid `#8fa2ff` with the dark label (7.2:1; white would be 2.4:1). Strong borders reach 3:1 in
  both. The old violet default (`#5b5bd6`, dark `#6e6ade`, whose white labels gave 4.39:1) is gone. The greys are tinted
  from the accent as above: warm toward cream in light, toward navy in dark. Lullaby's mark (`Logo.tsx`) keeps its icon
  colours whatever the brand.

**Semantic tokens (Layer 2).** These are the only colour names components may use:
- **Backgrounds and surfaces:** `--lx-bg` (1), `--lx-bg-subtle` (2), `--lx-surface` (the card: white or dark panel),
  `--lx-surface-raised` (popovers, menus), `--lx-overlay` (the dialog scrim).
- **Text:** `--lx-fg` (gray-12), `--lx-fg-muted` (gray-11), `--lx-fg-subtle` (gray-10, for placeholders only, never
  body text).
- **Borders and focus:** `--lx-border` (gray-6), `--lx-border-interactive` (gray-7), `--lx-border-strong` (gray-8),
  `--lx-ring` (accent-8).
- **Accent:** `--lx-solid` (accent-9), `--lx-solid-hover` (accent-10), `--lx-on-solid` (the chosen label),
  `--lx-accent-soft` (3), `--lx-accent-soft-hover` (4), `--lx-accent-fg` (11).
- **Status:** for each of danger, success, warning and info, `--lx-{s}-solid`, `--lx-{s}-on-solid`, `--lx-{s}-soft` and
  `--lx-{s}-fg`.

**Migration.** Today's names (`--primary-fill`, `--on-primary`, `--soft-*`, the shadcn names) become aliases of these
in `tokens.css` for one release, then go. The undefined `--success`, `--warning`, `--radius` and `--radius-element`
become real aliases at once.

### 2. Type: one scale, named steps

The soft look's body text stays 15px, the size the existing skill already sets.

| Token | Size / line height | Use |
|---|---|---|
| `caption` | 12 / 16 | Timestamps, helper text under fields, table meta |
| `label` | 13 / 18 | Field labels, tags, table headers, small buttons |
| `body-sm` | 14 / 20 | Secondary text, list row detail |
| `body` | 15 / 22 | Default text, console and account |
| `input` | 16 / 24 | Every input and select, so phones never zoom |
| `title-sm` | 18 / 24 | Card and section titles |
| `title` | 22 / 28 | Console page titles (`SoftPageHeader`), dialog titles |
| `heading` | 26 / 32 | The hosted card's heading (today hand-copied in five places) |
| `display` | 32 / 38 | Empty-state and handoff moments only |

- **Weights:** 400 body, 500 labels and buttons, 600 titles. No 300 and no 700.
- **Tracking:** −0.01em from `title-sm` up, −0.02em at `heading` and above.
- **Delivery:** Tailwind utilities (`text-body`, `text-title`), generated from the tokens. The 452 raw `text-[Npx]` uses
  are mapped mechanically: 13 → label, 14 → body-sm, 15 → body, 12 → caption, 18 → title-sm, 26 → heading, and 22/28
  → title or heading by context.
- **Fonts:** Manrope stays the default. The operator's font choice applies to hosted pages and emails only, never the
  console.

### 3. Space, density and radius

- **Space.** One scale, 4 · 8 · 12 · 16 · 24 · 32 · 40 · 48 · 64, as `--lx-space-1…9`. Gaps between sibling groups use
  `gap`, not margins.
  - **Density** is a factor of 0.9, 1 or 1.1, chosen by the operator and applied on hosted pages only. It multiplies
    the space tokens and control heights.
- **Radius.** One `--lx-radius-factor` (operator input: square, subtle, rounded, pill; rounded is the default soft
  look), with six steps, `--lx-radius-1…6` (4 · 8 · 12 · 16 · 24 · 28 px at the default), plus `--lx-radius-full`. Each
  component interprets the factor:
  - Buttons, segmented controls and tags follow it all the way to pill at "pill" (and are pills at the soft default).
  - Inputs follow it up to 16px; they never become pills, which would read as buttons.
  - Cards and trays use steps 5–6. That retires the six hand-made 20–28px radii.
  - Checkboxes, OTP cells and avatars have fixed shapes. A checkbox never becomes round, so it can't be mistaken for a
    radio button.

### 4. Elevation and motion

- **Elevation: four roles.**
  - `flat`: no shadow; separated by a border or tint.
  - `raised`: cards and trays.
  - `popover`: menus, selects, tooltips.
  - `dialog`: dialogs and sheets, over `--lx-overlay`.

  In dark mode, elevation shows as a lighter surface, not a heavier shadow. The hosted card offers Clerk's choice:
  `raised` (the default) or `flush`, for operators who embed it on their own background.
- **Motion: three durations and two easings.**
  - Durations: `--lx-duration-fast` 120ms (press, hover), `--lx-duration-base` 200ms (overlays in, step changes),
    `--lx-duration-slow` 320ms (sheet in).
  - Easings: `--lx-ease-standard`, and `--lx-ease-out` for entering.
  - Exits take about 70% of the enter time; nothing someone tapped eases in.
  - `prefers-reduced-motion` turns everything to an instant fade. An operator may switch motion off but never speed it
    up.
  - The dead overlay animations are re-done with these tokens, not by installing `tw-animate-css`. No motion library.

### 5. Components: one per job

The soft kit stays the house style. Each duplicate group is merged into one component, with a documented anatomy,
states and the tokens it reads:

| Job | The one component | Replaces |
|---|---|---|
| Show an error | `ErrorMessage` (inline at a field, or as a block; linked by `aria-describedby`; `role="alert"` only when it appears after an action) | `ErrorNote`, `Feedback`, `FormError`, `LiveError`, bare `Notice` errors |
| Confirm a destructive action | `ConfirmDialog` with optional `stepUp` | the account `useConfirm` |
| Re-authenticate | `StepUp` (TOTP, passkey, email code) | `ReauthFields` (password re-entry) |
| Loading | `Skeleton` with `ListSkeleton` / `CardSkeleton` presets; `Button loading` | `ListLoading`, raw `SoftSkeleton`, `BusyButton` / `Busy` |
| Card | `Card` (`raised` or `flush`, radius step 5) and `Tray` (step 6) | the six card treatments |
| Choose one of a few | `SegmentedControl` | `SegmentedPill`, restyled `Tabs`, restyled `ToggleGroup` (Tabs stays for real tab panels) |
| Nothing here yet | `EmptyState` | 8 one-off `<p>No …</p>` |
| Hosted page heading | `CardHeader` (logo, heading, subheading) | 5 hand-copied headings |

- The shadcn primitives stay vendored, restyled to read Layer 2 tokens, and are listed in `UPSTREAM.md`.
- The hard-coded `text-white`/`bg-black` (4 places) become `--lx-on-solid`/`--lx-overlay`.
- **Focus** is one style everywhere: a 2px `--lx-ring` outline at a 2px offset, `:focus-visible` only.

### 6. The hosted card: fixed anatomy and a public part API

```text
lx-root
└─ lx-page (layout: centered | split | full_bleed)
   ├─ lx-panel (split/full_bleed only: image or login message)
   └─ lx-card-box
      ├─ lx-card
      │  ├─ lx-card-header  ─ lx-logo · lx-title · lx-subtitle
      │  ├─ lx-card-body    ─ lx-field (lx-label · lx-input · lx-hint · lx-error) · lx-button · lx-divider · lx-alt-methods
      │  └─ lx-security     ─ domain, passkey and step-up notices (always visible)
      └─ lx-card-footer     ─ lx-footer-link · lx-language-picker · lx-legal
```

- Every part carries `data-lx-part="…"`. State is shown as `data-lx-state="loading|error|disabled|success"`, and button
  variants as `data-lx-variant="primary|secondary|ghost|link"`. The root also carries `data-lx-page="<id>"`, which hosted
  page is shown: one of the ten ids in `PAGES` (`crates/common/src/branding/css.rs`: `sign-in`, `sign-up`, `recovery`,
  `mfa`, `device`, `consent`, `org-setup`, `invitation`, `magic-link`, `signed-out`; the page map sits beside it).
  These names, and the token names, are Lullaby's public customisation API: listed in the docs and in
  `contracts/css.txt`, and changed only with one major version of deprecation.
- **Custom CSS, decided as Clerk-style with guards:**
  - Selectors may use only `[data-lx-part]`, `[data-lx-state]`, `[data-lx-variant]` and `[data-lx-page]`, plus
    pseudo-classes. Any other selector is refused when the CSS is saved; the existing `css.rs` validator is extended.
  - **`[data-lx-page="<id>"]` is an ancestor qualifier only.** It is accepted in front of a `[data-lx-part]` selector
    (`[data-lx-page="sign-in"] [data-lx-part="card"]`) and refused as the last compound of a selector, so
    `[data-lx-page="sign-in"] { display: none }` cannot hide the protected `security` part. An id that is not in `PAGES`
    is refused.
  - Every property is allowed except a deny list: `display`, `visibility`, `opacity`, `position`, `clip-path`, `content`
    and `transform` on `lx-security` and `lx-legal`; `url()` to any host other than the deployment's own asset store;
    `@import`; and `expression`/`behavior`.
  - The CSS loads inside `@layer lullaby-tenant`, after Lullaby's layers, so it wins only where it's meant to.
  - Why not Stripe-strict: operators already write custom CSS today, and an allowlist per part would break them. The
    deny list protects what matters, which is that security text stays visible and nothing loads from elsewhere.

### 7. Emails and server-rendered pages

- **Emails** use the resolved brand through an email-safe subset:
  - solid hex values only (no CSS variables);
  - the accent's step 9 for the button with its chosen label, step 11 for links;
  - the logo and the font stack with system fallbacks;
  - corners at the radius factor, capped at 12px, because email clients clip larger ones.
  - **Decided:** the accent, logo, font and corners, but not backgrounds. The body stays white, with a
    `prefers-color-scheme: dark` block for clients that honour it.
  - Buttons in sentence case, a 600px layout, a plain-text part always, and a footer at 4.5:1 (replacing `#999`).
  - `#0071E3` goes.
- **Server-rendered pages:** the consent page (`authorize.rs`) and the signed-out page (`end_session.rs`) move to the
  React frame, so they share the card anatomy, tokens and translations. If a route must stay server-rendered, it uses a
  generated `frame.css` built from the same tokens, never its own hex values. The "aurora" gradient goes: the soft look
  has no gradients.

### 8. Content and voice

- **Glossary:** sign in / sign out / sign up (never login or log in); account; passkey; authenticator app; email code;
  organization (US spelling in the UI); app (never "client" in operator-facing copy outside developer settings).
- **Message shapes:**
  - errors say "Couldn't [do the thing]." then what to do;
  - confirmations name the thing and the consequence;
  - buttons are verbs in sentence case, with no "OK" and no "Please";
  - one wording per message, kept in the catalogues.
- **Ellipses** are "…" only. "Don't", not "do not".
- **Hosted pages:** every page draws its text from the i18n catalogues (English and Hindi), including Invite,
  MagicLink, OrgSetup, AppHandoff and `pages/auth/*`. The catalogue completeness test covers them.

### 9. Enforcement

- **`web/scripts/check-design.mjs`**, run by `npm run check:design` and inside the image build's checks. It fails on:
  - raw `text-[Npx]`, `rounded-[…]` or `shadow-[…]`;
  - hex colours outside `tokens.css` and an allowlist (the logo, the QR code);
  - Tailwind palette classes; `text-white`/`bg-black`;
  - a `var(--…)` not defined in the token files;
  - inline `style=` outside an allowlist;
  - a hosted page string not drawn from the catalogue.

  Each failure names the token or component to use.
- **Rust tests** cover the scale generator (step roles, contrast at every step pair the rules name, for a set of
  awkward brand colours: pale yellow, near-black, neon green), the save-time gate, and the email renderer (no colour
  outside the resolved set).
- **Visual regression:** `web/scripts/shots.mjs` gains baselines and a diff threshold for about 24 states (sign-in
  steps, errors, the branded preview with three sample brands, console list, dialog, empty state), in light and dark,
  in WebKit. Run before a release and on any change to `styles/`, `components/` or `branding/`.
- **One source of truth:**
  - The design docs (`site/content/docs/design/`) are the rules.
  - `.claude/skills/auth-ui/SKILL.md` is generated from them by a script.
  - The outdated `.cursor/` copy is deleted.
  - `tokens.css`'s header comment points to the docs.

### 10. Where the system is written

`site/content/docs/design/` in Lullaby's mdBook, with one page each for:
- principles;
- surfaces (what each may change);
- colour, type, space and radius, elevation and motion;
- components (anatomy, states and tokens per component);
- patterns: the sign-in steps, forms and validation, loading, empty states, destructive actions and step-up, tables,
  page headers;
- content and voice;
- the branding contract: inputs, derivation, layering, part names, the custom CSS rules, deprecation;
- emails;
- accessibility;
- governance: how a token or part changes, who approves, how screenshots are updated.

`site/content/docs/operations/branding.mdx` becomes the operator's how-to and links into it.

### Order of work

Each phase is green before the next:
1. Token foundation and enforcement.
2. Merging components.
3. The brand contract and part API.
4. Emails and server pages.
5. The neutral console and docs.

The detailed plan names every file per phase.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Adopt Radix Themes wholesale, as WorkOS does

*   **Pros**:
    *   A mature token model, components and accessibility, ready-made.
    *   It matches WorkOS's own lineage.
*   **Cons**:
    *   It replaces the shadcn/Base UI primitives and the soft kit that 40-odd pages use.
    *   It brings Radix's look, which the founder chose not to adopt.
    *   It adds a large runtime dependency to the hosted pages, and its theming is a React prop, not something the
        server can hand to emails.
*   **Reason for Rejection**: The theory is what's worth taking: step roles, the radius factor, scaling. The library is
    not. Lullaby keeps its components and its look, and adopts the model.

### Alternative B: Stripe-strict custom CSS (an allowlist of properties per part)

*   **Pros**:
    *   The most stable public surface; no customer CSS can break a layout.
*   **Cons**:
    *   Operators already save free-form custom CSS. An allowlist would silently drop much of it on upgrade.
    *   Every new property someone reasonably needs becomes a release.
*   **Reason for Rejection**: The risk worth guarding is security text being hidden and assets loading from elsewhere.
    The deny list covers both without breaking existing CSS.

### Alternative C: Fixed scales only (pick the nearest Radix scale to the brand colour)

*   **Pros**:
    *   Every scale is hand-tuned and proven.
    *   No generator code to maintain.
*   **Cons**:
    *   An operator's exact brand colour isn't reproduced: their purple becomes Radix's violet.
    *   The design-conscious customers who most want branding notice it first.
*   **Reason for Rejection**: WorkOS and Clerk both render the customer's own colour. Generating in OKLCH with fixed
    step curves gives exact colours and predictable steps, and the contrast tests cover awkward inputs.

### Alternative D: Let the console wear the deployment's brand (today's behaviour)

*   **Pros**:
    *   An operator sees their own colour everywhere.
    *   No change.
*   **Cons**:
    *   Operators lose the line between Lullaby's controls and a preview of their brand.
    *   A brand that is fine on a sign-in card (a pale or loud accent) can make dense console tables hard to read.
    *   Console usability becomes a function of a customer's marketing colour.
*   **Reason for Rejection**: WorkOS, Clerk and Stripe all keep their dashboards neutral and show the brand in a preview.
    The logo in the header keeps the console feeling like theirs.

### Alternative E: Rules as a lint config only, with no written system

*   **Pros**:
    *   Fast.
    *   Enforced from day one.
*   **Cons**:
    *   Lint can ban a raw size, but it can't say which step a caption is, how a confirmation should read, or what an
        operator may change.
    *   Operators can't read a lint config.
*   **Reason for Rejection**: Enforcement works only when it points at written rules. The docs are the rules; the check
    and the agent skill are generated from or point to them.

### Alternative F: Keep the server-rendered consent and signed-out pages, and restyle them by hand

*   **Pros**:
    *   Smaller change.
    *   No new React routes.
*   **Cons**:
    *   They stay outside translations, the card anatomy and the part API, and drift again with the next change.
*   **Reason for Rejection**: Moving them into the frame puts them on the same rails as every other hosted page. Where a
    route must stay server-rendered, a generated `frame.css` keeps it on the tokens.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Accessibility:** WCAG 2.2 AA on every surface.
    *   4.5:1 for text, 3:1 for controls and focus rings, 24px targets, 16px inputs.
    *   Errors linked to their fields; reduced motion respected.
    *   Enforced by the save-time contrast gate, by the scale tests, and by an axe pass in the screenshot run.
*   **Compatibility:**
    *   Existing operator brands keep working: each stored setting maps onto a new input, and the old CSS variable
        names stay as aliases for one release.
    *   Existing custom CSS is checked against the new selector rules in the console. A rule that would now be refused
        is listed with its replacement part name, and keeps working for one release under a warning.
*   **Performance:** no new runtime dependency on the hosted pages. Scales are computed when a brand is saved, never on
    page load. `frame.css` is static.
*   **Rollout:** each phase ships as its own commits to `main`, green, and reaches the dev deployment first.
    Production gets it with the next `release`.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are in the Lullaby repository. Every phase ends with these checks green:
- `npm run typecheck`, `npm test` and `npm run check:design` (from Phase 1);
- `cargo fmt --check`, `clippy -D warnings` and the full suite;
- the screenshot run (from Phase 1).

### Phase 1: Token foundation and enforcement

#### 1. `web/src/styles/tokens.css` (Modify)
*   Becomes Layers 1–3:
    *   Lullaby's default accent scale (generated from the icon's horizon blue `#2b3fd0`, dark step 9 `#8fa2ff`), the grey scale and
        the four fixed status scales, all as `--lx-*` in light and dark.
    *   The semantic tokens (section 1); the space, type, radius, elevation and motion tokens (sections 2–4).
*   Dark values are written once, through a generated block used by both the `data-theme` and the media selector,
    which ends the duplication.
*   Today's names (`--primary-fill`, `--on-primary`, `--soft-*`, the shadcn names) become aliases. `--success`,
    `--warning`, `--radius` and `--radius-element` are defined.

#### 2. `web/scripts/gen-tokens.mjs` (Create)
*   Writes the dark block and the Tailwind theme (`@theme` type and space utilities: `text-caption…text-display`,
    `rounded-1…6`, `shadow-raised/popover/dialog`) from one token table, so the two can't drift.

#### 3. `web/src/index.css` (Modify)
*   Maps the Layer 2 tokens to Tailwind (`@theme inline`).
*   The five keyframes use the motion tokens; one reduced-motion rule.
*   Defines `data-starting-style`/`data-ending-style` transitions for Base UI overlays, which revives the dead dialog,
    popover and menu animations without `tw-animate-css`.

#### 4. `web/src/styles/soft-kit.css`, `web/src/styles/signin-frame.css` (Modify)
*   Every raw px value, radius and hex fallback replaced with tokens.
*   `signin-frame.css` reads the frame's brand variables (`--lx-*` set by `frameVars`) with Lullaby's defaults as
    fallbacks, never a raw hex.

#### 5. `web/scripts/check-design.mjs` (Create); `web/package.json` (Modify: `check:design` script); `Dockerfile` (Modify: run it in the web checks)
*   Fails on raw font sizes, radii and shadows; hex outside `tokens.css` and the allowlist (`Logo.tsx`, the QR code);
    palette classes; `text-white`/`bg-black`; undefined `var(--…)`; and inline `style=` outside the allowlist
    (charts, meters, `frameVars`).
*   Each failure names the replacement. A baseline file lists today's violations by file, so the check fails only on
    new ones until each phase clears its share.

#### 6. Mechanical type and radius migration: every `web/src/**/*.tsx` with `text-[Npx]`, `rounded-[…]`, `shadow-[…]` (Modify)
*   About 450 type uses in 89 files and 56 radius and shadow uses, mapped as section 2 specifies.
*   Done by a one-off codemod, then reviewed by eye on the screenshot run. Ambiguous 22px and 28px uses are decided per
    file.

#### 7. `web/scripts/shots.mjs` (Modify); `web/tests/visual/` (Create: baselines)
*   About 24 states in WebKit, light and dark, at 1280 and 390 wide:
    *   the sign-in steps (identifier, code, MFA, name, error);
    *   three sample brands (pale yellow, near-black, neon green) on the frame;
    *   the console list, detail, dialog, empty state and skeleton;
    *   the account center security page.
*   Diffs above a threshold fail. An axe pass runs on each state.
*   `web/scripts/console-states.mjs` is deleted (it is tracked as "throwaway").

#### 8. `web/src/components/shadcn/tabs.tsx`, `dialog.tsx`, `sheet.tsx` (Modify)
*   `text-white` and `bg-black` become `--lx-on-solid` and `--lx-overlay`.
*   One focus style (2px `--lx-ring` at a 2px offset) across every shadcn primitive and the soft kit.

### Phase 2: One component per job

#### 9. `web/src/components/soft/soft-kit.tsx` (Modify)
*   `Card` (`raised` or `flush`) and `Tray` read radius steps 5 and 6. `SoftCard` becomes an alias for one release.
*   New `EmptyState` (replaces `SoftEmpty`, alias kept) and `SegmentedControl` (replaces `SegmentedPill`).
*   New `CardHeader` for the hosted heading (logo, heading, subheading).

#### 10. `web/src/components/feedback/ErrorMessage.tsx` (Create); `components/dashboard/shared.tsx`, `pages/account/_parts/Feedback.tsx`, `pages/auth/signin-parts.tsx` (Modify)
*   `ErrorMessage`, inline or as a block, links itself to its field via `aria-describedby`.
*   `ErrorNote`, `Feedback`, `FormError` and `LiveError` are re-implemented on it, then replaced at their call sites.

#### 11. `web/src/components/dashboard/shared.tsx` (Modify: `ConfirmDialog`, `ListSkeleton`, `BusyButton`); `pages/account/_parts/ConfirmDialog.tsx`, `components/ReauthFields.tsx` (Delete after migration); the 9 account pages using `useConfirm` and the 2 using `ReauthFields` (Modify)
*   Account pages move to `ConfirmDialog` with `stepUp`.
*   `ReauthFields` is replaced by `StepUpFields`.
*   `ListLoading` and the raw `SoftSkeleton` become the `Skeleton` presets; `BusyButton` and `Busy` become
    `Button loading`.

#### 12. The 8 one-off empty states and 5 hand-copied headings (Modify)
*   Empty states in `OrgSetup.tsx`, `Settings.tsx`, `SigningKeys.tsx`, `DeveloperScopes.tsx`, `PermissionsSync.tsx`
    (2), `Groups.tsx` and `OrgDevelopersTab.tsx` become `EmptyState`.
*   Headings in `AppHandoff.tsx`, `StatusCard.tsx`, `signin-parts.tsx`, `soft-kit.tsx` and `ConsentPage.tsx` become
    `CardHeader`.

#### 13. `web/src/components/shadcn/UPSTREAM.md`, `web/src/components/panelui/UPSTREAM.md` (Modify)
*   Record the token restyling, and correct the `--success`/`--warning` claim.

### Phase 3: The brand contract and the part API

#### 14. `crates/common/src/branding/color.rs` (Modify)
*   OKLCH 12-step generator (solid and alpha) for light and dark.
*   The grey derived from the accent hue, or from the operator's grey tint.
*   The label pick for step 9 and the step 9 adjustment.
*   Tests: step roles, and the required contrast pairs for a set of awkward inputs.

#### 15. `crates/common/src/branding.rs` (Modify); `migrations/007_brand_scales.sql` (Create)
*   The inputs gain `gray_tint`, `density`, `elevation` (raised or flush) and `motion` (on or off).
*   Today's `corners` maps onto the radius factor.
*   The resolved brand stores the generated scales (a JSONB column per layer) and a `contract_version`.
*   The save path runs the contrast gate: refuse, with the ratio and the nearest passing colour.

#### 16. `crates/common/src/branding/css.rs` (Modify)
*   The custom CSS validator accepts only `[data-lx-part]`, `[data-lx-state]` and `[data-lx-variant]` selectors (plus
    pseudo-classes), and applies the deny list (section 6).
*   Existing CSS that fails is accepted with warnings for one release (`contract_version` 1), then refused.

#### 17. `crates/api/src/brand_page.rs` (Modify)
*   Stops injecting the deployment brand on `html:root` for console and account routes. The hosted frame routes get
    the resolved scale variables on the frame.

#### 18. `web/src/lib/branding.ts`, `web/src/components/auth/SignInFrame.tsx`, `web/src/pages/UniversalLogin.tsx`, `web/src/pages/auth/*`, `Invite.tsx`, `MagicLink.tsx`, `DevicePage.tsx`, `ConsentPage.tsx`, `OrgSetup.tsx`, `AppHandoff.tsx` (Modify)
*   `frameVars` sets `--lx-*` from the resolved brand.
*   Every part of the card anatomy carries `data-lx-part`, `data-lx-state` and `data-lx-variant`.
*   `lx-security` is always rendered when there is a security notice. CSS can restyle it but not hide it, and the
    validator enforces that.
*   `UniversalLogin.tsx`'s raw `<button>`s become `Button` with variants.

#### 19. `web/src/pages/dashboard/Branding.tsx`, `web/src/components/dashboard/BrandPreview.tsx` (Modify)
*   New inputs (grey tint, density, elevation, motion).
*   The contrast gate's refusal shown with a one-click fix.
*   The preview renders from the server-resolved brand.
*   A "Custom CSS" panel lists rules the new contract will refuse, with their replacement parts.

### Phase 4: Emails and server-rendered pages

#### 20. `crates/common/src/email.rs`, `crates/common/src/email_i18n.rs` (Modify)
*   The layout reads the email-safe subset of the resolved brand (section 7). `#0071E3`, `#666` and `#999` are gone.
*   Sentence-case buttons, a dark-mode block, a 4.5:1 footer, and a plain-text part for every message.
*   Tests: no colour outside the resolved set, every message has text and HTML parts, button labels in sentence case.

#### 21. `crates/api/src/handlers/authorize.rs`, `crates/api/src/handlers/end_session.rs` (Modify); `web/src/pages/SignedOut.tsx` (Create)
*   The server-rendered consent fallback and the signed-out page redirect into the React frame
    (`/authorize/consent`, `/signed-out`). Their inline CSS (Inter, the aurora gradient, the hex values) is removed.
*   Any page that must stay server-rendered links a generated `static/frame.css` from `gen-tokens.mjs`.

#### 22. `web/src/i18n/en.ts`, `hi.ts`, and the untranslated hosted pages (Modify)
*   Every hosted string goes into the catalogues, and the copy follows the glossary.
*   The catalogue completeness test covers every hosted page, and `check:design` fails on an inline hosted string.

### Phase 5: The neutral console, docs and the skill

#### 23. `web/src/components/shell/AppShell.tsx`, `Topbar.tsx`, `Sidebar.tsx` (Modify)
*   The console uses Lullaby's own tokens only.
*   The operator's logo appears in the console header from the branding settings.

#### 24. `site/content/docs/design/` (Create, one page per heading in section 10); `docs/src/SUMMARY.md`, `site/content/docs/operations/branding.mdx` (Modify)
*   The design system, with live examples drawn from the screenshot baselines.
*   `branding.md` becomes the operator's how-to and links to the branding contract.

#### 25. `scripts/gen-agent-skill.mjs` (Create); `.claude/skills/auth-ui/SKILL.md` (Generated); `.cursor/skills/auth-ui/` (Delete); `AGENTS.md` (Modify)
*   The skill is generated from `site/content/docs/design/` and checked in. `check:design` fails when it's stale.
*   `AGENTS.md` points to the docs.

#### 26. `CHANGELOG.md`, `ROADMAP.md` (Modify)
*   Changelog entries per phase, including the branding contract version and the CSS deprecation.

### As built (27 Nov 2026)

The build follows this design. Where the code settled a detail differently, the code is the record and this list says
how:

*   **Label on a brand colour.** White or Lullaby's dark ink (`#1a1a22`), whichever reaches 4.5:1 on step 9, rather
    than the brand's own step 12; step 9 moves when neither does (`color.rs`, `SchemeScales::adjusted_from`).
*   **The contrast gate.** The generator guarantees step 11 on step 2 at 4.5:1 and step 8 on step 1 at 3:1 by
    construction, so the gate checks what an operator can still break: links (step 11) at 4.5:1 on the page colour
    they set and on the card, and the focus ring (step 8) at 3:1 on that page colour (`contrast_gate`).
*   **Emails.** The message sits in a white card on Lullaby's neutral cream page (`#f8f6f1`, dark `#070b24`), not on
    plain white, and the product name and the code use weight 700, which mail clients render more evenly than 600.
*   **No `frame.css`.** The consent and signed-out pages moved to the React frame, so no route stays server-rendered
    and no generated `frame.css` is needed.
*   **Corners.** Buttons follow the radius factor to a pill; inputs follow it up to 16px. Segmented controls and tags
    are console parts, which always wear Lullaby's own look, so they stay pills; checkboxes and OTP cells keep fixed
    shapes.
*   **Languages.** English and Hindi. Spanish was dropped by the founder on 27 Nov 2026.
*   **Re-authentication.** `ReauthFields` (the current password, or a code sent by SMS or email) stays for the email
    change and the phone account's password: replacing it with step-up factors needs those endpoints to accept a
    step-up proof, a server change that waits for the founder.
*   **A `message` part** names the brand's line above the card (`.sf__message` before the part API).

### Verification Plan

*   **Web:** `npm run typecheck`, `npm test`, `npm run check:design` with no baseline entries left by Phase 5, and
    `node scripts/shots.mjs --check` (screenshot diffs and axe) in WebKit.
*   **Rust:** `cargo fmt --check`, `cargo clippy -D warnings` and the full suite, including the scale generator, the
    contrast gate, the CSS validator and the email renderer tests.
*   **On the operator's development deployment:**
    *   brand it with the three awkward sample colours and see the gate work;
    *   sign in end to end on the web and in a native app;
    *   receive a sign-in email in light and dark mail clients;
    *   check that the console stays neutral.
*   **The CUJs:** each of the five walked on dev before the next `release`.

--------------------------------------------------------------------------------

*Drafted with EGM*
