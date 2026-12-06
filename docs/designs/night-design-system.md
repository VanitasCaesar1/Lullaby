# The night design system

*   **Author:** Chakravarthi Chintapatla
*   **Status:** Approved by the founder on 2026-12-05, with settled decisions 8–13 added after the console mocks. EGM
    reviews: zoom-out, comprehension, structure, style, design, implementation readiness and codebase details on the
    first draft; a second design review of the revised sections, resolved in this version.
*   **Date:** 2026-12-05
*   **Supersedes:** the look of `docs/designs/design-system.md` (the "soft" look: Manrope, pill inputs, rounded trays,
    raised cards). That design's token layers, brand contract, part API, component set and checks stay, and this design
    builds on them.

--------------------------------------------------------------------------------

## Overview

Lullaby's website (`site/`: the landing page and the docs) has its own look: Fraunces for titles and Instrument Sans
for text; a night-navy ground, cream text and a gold that means "lit"; hairline rules instead of boxes; and halftone
dots and the real phase of the moon as its only ornaments. The product still wears the older soft look: Manrope,
pill-shaped inputs, rounded trays, raised cards, and a blue block for the selected item in the console.

This design makes the website's look the product's look, on every surface Lullaby draws: the admin console, the
account center, the hosted sign-in pages' default look (what a deployment shows before an operator brands it), the
emails, and the website itself, which from now on reads its colours from the product's token table.

It changes Lullaby's defaults and Lullaby's own pages. It doesn't add operator inputs or rename public names. Saved
brands keep their colours, fonts and corners; the few things that do change for them are listed in Goal 10 and in
the changelog.

### Words used in this document

| Word | Meaning |
|---|---|
| **night**, **paper** | Lullaby's two themes: night is dark (the website's look), paper is light. "Theme" always means one of these; a mail client's light or dark setting is its "mode". |
| **ink** `#070b24` | the night ground |
| **cream** `#fbf3e0` | night's strong text, and night's primary button |
| **navy** `#0c1240` | paper's strong text, and paper's primary button |
| **paper ground** `#f8f6f1` | the paper page |
| **paper white** `#fffdf7` | the paper card |
| **gold** `#efcf92`, **paper gold** `#8a5a12` | the lit colour in night and in paper |
| **ground** | the colour behind content: `--lx-bg` on a page, `--lx-surface` on a card |
| **the primary** | the fill of the one primary button |
| **accent** | the operator's brand colour as a 12-step scale (`--lx-accent-1…12`). An operator sets it through the `primary_color` input; step 9 (the solid-fill step) is the fill it gives. Lullaby's own accent is horizon blue `#2b3fd0` (paper) and lavender `#8fa2ff` (night). |
| **own accent** | a brand whose accent step 9 differs from Lullaby's in either theme. The code computes it as `hasOwnGreys` in `web/src/lib/branding.ts` and marks the frame with `data-own-greys`. |
| **own colours** | a brand with any colour input set (a primary colour or a grey tint). Its greys are generated from the tint, or from the primary colour when there is no tint (`gray_tint.unwrap_or(accent)` in `color.rs`). |
| **hosted frame** | the `.sf` element in `web/src/components/auth/SignInFrame.tsx` that wraps every hosted page. A brand's variables are set on it, never on `:root`. |
| **surface** | one of the places Lullaby draws: hosted pages, account center, console, emails (the page `surfaces.mdx`). The token `--lx-surface` is always written with its prefix. |

### Settled before drafting

The founder settled seven decisions on 2026-12-05:
1. **Scope:** everything, defaults included. Every unbranded deployment gets the new hosted look on upgrade.
2. **Themes:** two, night and paper.
3. **Gold** is a fixed, Lullaby-only lit colour. Links, selection fills and the focus ring stay the accent.
4. **The default primary** is cream with an ink label in night, and navy with a cream label in paper. A brand with its
   own accent still gets its accent as the primary.
5. **Fraunces** sets titles everywhere, the hosted card's heading included. Instrument Sans sets all other text,
   JetBrains Mono all code. Manrope goes.
6. **One token table** (`web/scripts/gen-tokens.mjs`) writes the product's tokens and the website's.
7. **Everything now,** including console screens that the post-quantum plan (`docs/designs/post-quantum.md`) will later
   remove: Providers, parts of Directory, and the passkey options.

After seeing the console mocks, the founder settled two more on the same day:
8. **The console's look is the night-sky panel** ("direction B" of the three mocks): each console page opens on a
   panel of the website's night sky, with stars, the halftone moon and a halftone lower edge, and the page title in
   Fraunces on it. See [The sky panel](#the-sky-panel).
9. **The shell is shadcn's sidebar-08 layout**: collapsible sections with their pages under them, the account menu at
   the bottom of the sidebar, and the page on an inset surface under a bar with the sidebar toggle and a breadcrumb.
   It is built, in the current look, on branch `console/sidebar-shell` (PR #6, not yet merged); this design restyles
   it.
   See [The console shell](#the-console-shell).
   **Amended 2026-12-06 (founder): the sidebar has three tabs and a quick search.** A strip of three tabs sits under
   the logo (Console, Security, You), each with its own list of pages, and a "Search pages" field with ⌘K opens a page
   jump. See [Sidebar tabs and quick search](#sidebar-tabs-and-quick-search).

The founder answered the mocks' open questions the same day:
10. **The console and the account center load the full variable Fraunces** (118 KB, with its `SOFT` and `opsz`
    axes). The hosted pages keep the 17.8 KB cut. See [Faces](#faces-and-the-type-scale).
11. **The moon shows tonight's real phase**, on the sky panel and in a phase line in the sidebar. See
    [The sky panel](#the-sky-panel).
12. **The sky panel is drawn in the account center too**, so every console and account page opens on it.
13. **Status as words and 44px rows**, as Goal 7 says. The founder had no preference between these and the mock's gold
    dots and 62px rows; this design keeps the approved goal: gold on every active row would put the lit colour in
    the content (Goal 3), and 62px rows show 29% fewer rows than 44px ones. Changing either later means this decision,
    Goal 7 and Phase 5 (and, for the dots, Goal 3, the lit rules and `StatusText`).

--------------------------------------------------------------------------------

## The problem

- **Two looks.** A visitor reads about Lullaby on a night-blue page set in Fraunces, clicks "Sign in" to the console,
  and lands in a cream-and-blue dashboard set in Manrope with pill-shaped inputs, buttons and tags. The two share
  colour roots (the console's night ground is already the website's ink, its accent is the website's lavender) but
  nothing a person would recognise: not the type, not the shapes, not the emphasis colour.
- **The console shares nothing with the website.** Seen in its own screenshots:
  - every user row repeats three icon buttons, with a red delete bin on every row;
  - roles are coloured pills in four shades, and status is a coloured dot plus a word;
  - rows are tall, cards float on shadows, and the selected sidebar item is a solid blue block;
  - "Menu" and "Manage" labels sit over the sidebar groups, and an "Admin console" label in the top bar repeats what
    the page already says.

  None of these is wrong on its own; together they are a generic admin template's defaults.
- **The hosted default doesn't match the product it belongs to.** An unbranded deployment's sign-in page is the first
  Lullaby screen most people see, and it shows the soft look.
- **The rules describe the old look.** The design pages (`site/content/docs/design/`), the generated agent skill, the
  token table and `check:design` all encode Manrope, 15px body, pill inputs and 20–28px trays. A contributor or agent
  following them today builds the old look.
- **The values live in three places.** The website's colours and type are in `site/components/landing/landing.module.css`
  and `site/app/global.css`; the product's are in `web/scripts/gen-tokens.mjs`; Lullaby's default brand is also
  written in Rust (`crates/common/src/branding.rs`, `branding/color.rs`, `email.rs`). The two looks drifted apart
  because each copy changed on its own.

## Goals

1.  **One look, one source of values.** The website and every product surface use the same palette, type steps,
    radii, rules and motion, written once in `web/scripts/gen-tokens.mjs`. It writes `web/src/styles/tokens.css` and
    `site/app/lx-tokens.css`, and a Rust test checks Lullaby's default brand against it. A stale output fails
    `check:design`. (Faces are named in the table but loaded separately: the website keeps its own font files.)
2.  **Two themes, both accessible.** Night and paper each meet WCAG 2.2 AA: text 4.5:1, controls, borders that
    identify a control, and focus rings 3:1, measured by the contrast tests for every semantic pair.
3.  **A lit colour.** One token, `--lx-lit`: gold in night, paper gold in paper. No brand changes it. It appears only
    in the shell (the current page's mark, the phase line's moon) and on the sky panel (its moon and glow), never in a
    page's content, so in the content the accent stays the one emphasis. It never colours text and never draws the
    focus ring.
4.  **Lullaby's default primary is cream and navy.** Unbranded pages show a cream primary with an ink label (night) or
    a navy primary with a cream label (paper). A brand with its own accent shows its accent, as today. `--lx-solid` and
    `--lx-on-solid` keep their names and meaning.
5.  **The website's type in the product.** Instrument Sans for text, Fraunces for titles (named steps only), JetBrains
    Mono for code in the console and account center. Manrope is removed from `web/`, the Rust defaults and the emails.
    The hosted pages load at most 60 KB (61,440 bytes) more font than today.
6.  **The website's shapes.** Hairline rules between rows and a stronger rule to open a section, instead of floating
    cards; radii from the website's set; shadows only on overlays (menus, dialogs, sheets) and on the hosted card;
    hover as a colour change and an arrow nudge, not a background fill.
7.  **A console that looks like Lullaby.** Row actions behind one menu per row; roles as text with only the Owner
    marked; status as coloured words, coloured only when something needs attention; 44px rows; the sidebar-08 shell
    with the current page marked in gold; the night-sky panel behind each console page's title. Every console and
    account screen is reworked against the new rules, including the ones the post-quantum plan will remove.
8.  **Ornament only in the shell.** The night-sky panel, with the halftone moon at tonight's phase, opens every
    console and account page, and the sidebar repeats the phase in one quiet line. No moon or other ornament appears
    in a page's content (forms, tables, messages, empty states), on the hosted pages or in emails.
9.  **Rules that describe the new look, still enforced.** The design pages are rewritten; the agent skill is
    regenerated from them; `check:design` gains the new rules (Fraunces only through the title steps, gold only in its
    three files, the primary only in its readers, the font budget); the WebKit visual baselines are regenerated from
    reviewed diffs; the axe scan stays clean.
10. **Branded deployments keep their brand, and what changes for them is listed.** A saved accent, grey tint, font,
    corner choice, density, elevation, button style, logo and custom CSS render as before, with these exceptions,
    which the changelog's Behaviour section names:
    - a brand without its own accent (a grey tint, a font or a logo only) gets Lullaby's new cream and navy primary
      and paper card;
    - a brand that chose the default `rounded` corners gets the new default radii (16px card, 8px inputs), since
      `rounded` means "Lullaby's corners"; `square`, `subtle` and `pill` keep their exact radii;
    - hosted inputs lose their fill and gain a 3:1 border; for a brand with its own colours, grey step 8 (the border)
      is regenerated darker to reach 3:1;
    - the type steps' weights and tracking follow the new scale when the brand's font is used.

## Non-goals

*   **New operator inputs.** No new branding field, no gold input, no theme picker for operators. `font = "default"`
    keeps its name and now means the new faces.
*   **Renaming or removing public names.** No token, part, state, variant, page id or operator value is renamed or
    removed. New tokens are additions listed through `UPDATE_CONTRACTS=1`.
*   **The animated sky in the product.** The WebGL night sky stays on the website. The hosted pages keep their rule
    against decorative animation.
*   **New status colours.** Danger, success, warning and info keep their scales and stay unbrandable. Their use changes
    in one way (Goal 7): the normal state is no longer green.
*   **Changing flows, handlers, guards, redirects or APIs.** No route, permission check or confirmation changes.
*   **Translating the console and account center.** They stay English.
*   **Native mobile screens.** Apps draw their own.
*   **A way back to the soft look.** No "classic" theme or font value. Rolling back is reverting the release (see Risks).

## Settled questions

The four questions open when the goals were approved are settled in the Technical plan, each with its measurement:

*   **The paper gold** is `#8a5a12`: 5.47:1 on the paper ground and 5.81:1 on paper white. See
    [Colour](#colour-night-and-paper).
*   **Devanagari** comes from the system's own Devanagari face by ordinary font fallback (Kohinoor Devanagari on
    Apple systems, Noto Sans Devanagari on Android and most Linux, Nirmala UI on Windows), at no byte cost. See
    [Faces](#faces-and-the-type-scale).
*   **The email heading** uses the display stack's serif fallbacks (`'Iowan Old Style', 'Palatino Linotype', Palatino,
    Georgia, serif`) when the brand's font is `default`. See [Emails](#emails).
*   **Body size** stays 15px. See [Faces](#faces-and-the-type-scale).

## Open questions

*   **The moon on the hosted split panel.** The approved Goal 8 also named the hosted page's split panel. Review
    narrowed it: the split layout is off by default (`centered` is the default), so few people would see it, and it
    would put the lit colour inside the brandable frame. The founder may restore it as its own decision.
*   **An operator who picks exactly `#2b3fd0`.** Their accent equals Lullaby's, so they count as having no accent of
    their own and get the navy primary. Accepted as a known limit unless the founder wants a server-side flag (see
    Alternatives).

## Critical user journeys

### CUJ 1: An unbranded deployment upgrades

*   **Given**: a deployment that never saved a brand, running the release before this one.
*   **When**: it upgrades and a person opens the sign-in page, once with a light system theme and once with dark.
*   **Then**: the page shows paper or night: the card heading in Fraunces, the rest in Instrument Sans, a navy (paper)
    or cream (night) primary button, bordered inputs, and the accent (horizon blue or lavender) on links and the focus
    ring. Contrast passes in both. The page loads at most 60 KB more font than before. The changelog's Behaviour
    section lists the change.

### CUJ 2: A deployment with its own accent upgrades

*   **Given**: a deployment with a saved primary colour, a font, `pill` corners, and custom CSS targeting
    `[data-lx-part]`.
*   **When**: it upgrades.
*   **Then**: the sign-in page keeps the brand's accent as its primary and links, the brand's font for titles and text,
    its card and button corners at the same radii as before, and its white card in paper. The custom CSS applies to
    the same parts. No gold appears. Inputs are bordered instead of filled.

### CUJ 3: A deployment with only a logo upgrades

*   **Given**: a deployment that saved only a logo, whose stored brand row holds the default colour scales of its save
    date.
*   **When**: it upgrades.
*   **Then**: the sign-in page shows its logo with Lullaby's new defaults, exactly as CUJ 1: the new greys (the stored
    scales are from an older generator version, so they are regenerated, and with no colour input set that gives
    Lullaby's defaults), the navy or cream primary, paper white card.

### CUJ 4: An administrator works in the console

*   **Given**: an administrator on the console in paper and then in night.
*   **When**: they open Users, filter, open one user's actions, and delete a user.
*   **Then**: the page title is Fraunces on the sky panel; the sidebar's People section is open and Users carries a
    gold mark; the table is ruled 44px rows
    with roles as text and status as words; each row's actions open from one menu; the delete confirmation names the
    user and the consequence and asks for the step-up proof as today. Keyboard focus shows the accent ring everywhere.

### CUJ 5: An end user receives an email code

*   **Given**: an unbranded deployment, and a mail client in light mode, then one that honours dark mode.
*   **When**: the user receives an email code.
*   **Then**: the product name at the top is in the system serif stack and the body in a system sans (Instrument Sans
    where installed). The button is navy with a cream label in light mode and cream with an ink label in dark mode.
    Contrast passes in both modes. The plain-text part carries the same code.

### CUJ 6: A contributor changes a shared value

*   **Given**: a contributor who needs to adjust the gold.
*   **When**: they edit the token table in `web/scripts/gen-tokens.mjs` and run it.
*   **Then**: both `web/src/styles/tokens.css` and `site/app/lx-tokens.css` change, and the website and the product
    pick up the new value with no other edit. `check:design` fails if either output was not regenerated, and the Rust
    test fails if Lullaby's default brand in Rust disagrees with the table.

### CUJ 7: A Hindi visitor signs in

*   **Given**: a hosted page served in Hindi.
*   **When**: the page renders.
*   **Then**: Devanagari characters render in the system's Devanagari face and Latin characters in Instrument Sans or
    Fraunces, with no missing glyphs.

### CUJ 8: An account holder with nothing to show

*   **Given**: a person in the account center with no API keys.
*   **When**: they open API keys.
*   **Then**: under the page's sky panel, the empty state shows a Fraunces title, one line of text and the action
    that fills it ("Create API key"), and no second moon.

--------------------------------------------------------------------------------

## Technical plan

The product's three token layers, the brand contract, the part API and the checks stay as
`docs/designs/design-system.md` built them. This design:
- changes values in the token table;
- adds three groups of tokens (the primary, the faces, and the website's own values) and one private token (lit);
- gives the generator a second output for the website;
- restyles the kit and every screen against the new values;
- then changes the console's and account center's row layout in a phase of its own.

The work runs in seven phases, defined in the [Detailed implementation plan](#detailed-implementation-plan): 1 the
table, faces and defaults; 2 the kit and the shell; 3 console restyle; 4 account restyle; 5 the row layout on both;
6 the hosted pages and emails; 7 the website. Phases 3 and 5 split into several PRs; the plan lists all twelve.

### How the values flow

```text
web/scripts/gen-tokens.mjs  (the one token table)
   │
   ├─▶ web/src/styles/tokens.css   the product: :root (paper), night, the hosted frame's brand blocks, the Tailwind theme
   ├─▶ site/app/lx-tokens.css      the website: paper and night colours, radii, space, motion, the website's own values
   └─▶ (read as source by)         the Rust test default_scales_match_the_web_token_table in
                                   crates/common/src/branding/color.rs, which already parses this file and checks
                                   color::default_scales() against it
```

No JSON output is added. The existing Rust test reads `gen-tokens.mjs` at run time through `CARGO_MANIFEST_DIR`, which
works in the Docker image (its Rust stage copies `web/scripts/gen-tokens.mjs`). The test reads arrays by splitting on
commas, so each new value Rust must agree with is written in the table as a one-line string constant
(`const primaryPaper = '#0c1240'`, `const fontSans = "…"`) that the test finds by name. Phase 1 extends the test to the
night greys and the font stacks; Phase 6, when `email.rs` changes, extends it to the email's card and button defaults
(see The checks).

### Colour: night and paper

**What stays.** The accent scales and the status scales are unchanged. The paper grey scale is already cream and
navy (paper ground `#f8f6f1` to navy `#0c1240`) and stays. The night ground is already ink.

**Five night grey steps move to the website's values**, so the product's night text and rules match the website's:

| Step | Use | Today | New | Source |
|---|---|---|---|---|
| gray-6 | dividers | `#1b2250` | `#202542` | the website's hairline, `rgb(182 196 253 / 0.14)` over ink, as solid hex |
| gray-7 | interactive border, section rule | `#283166` | `#383f61` | the website's strong rule, the same at 0.28 |
| gray-10 | placeholders | `#8590cc` | `#949fd4` | the website's muted text |
| gray-11 | muted text | `#aab0d6` | `#b9c3ef` | the website's body text |
| gray-12 | strong text | `#f4eedf` | `#fbf3e0` | cream |

Paper steps don't change. The same values change in `crates/common/src/branding/color.rs` (`default_scales`), and the
Rust test fails until they do.

**Stored scales carry a generator version.** A brand layer stores the scales generated when it was saved, with the
inputs they came from, and `ResolvedBrand` uses stored scales while those inputs still match the merged inputs (all
layers' colour inputs combined; `crates/common/src/branding.rs`, the `stored … .find(|s| s.inputs == inputs)` step).
This design changes what the generator makes (the default night greys, and grey step 8 below), so scales stored
before it are stale even when their inputs match. `StoredScales` gains `generator: u32` (serde default 0; this
release writes 1), and the resolver uses a stored entry only when its `generator` is current; otherwise it generates
from the inputs, as it already does when inputs differ. A deployment that saved only a logo has empty inputs, so it
gets `color::default_scales()`: the new defaults (CUJ 3). Rows are read differently, not rewritten; the next save
stores current scales.

**Grey step 8 reaches 3:1.** Bordered inputs (below) draw their border in grey step 8. Lullaby's own step 8 was set by
hand and passes (3.38:1 paper, 3.82:1 night). A brand's greys come from `gray_steps` in `color.rs`, whose fixed
lightness curve puts step 8 near 2:1 against a white card. `gray_steps` gains the same nudge `accent_steps` already
applies to accent step 8: step 8 moves away from the ground until it reaches 3:1 against step 1 in paper (a white card
is lighter than step 1, so it passes there too) and against step 3 in night (the lightest ground a night card made from
the brand's greys uses). That is a change in the generator, which is why stored scales carry a version.

**Semantic tokens that change value.** Every other semantic token keeps its definition and changes only where it
points at a changed step.

| Token | Paper today → new | Night today → new |
|---|---|---|
| `--lx-surface` | `#ffffff` → paper white `#fffdf7` | `#10163a`, unchanged |
| `--lx-surface-raised` | `#ffffff` → `#fffdf7` | `#141b44`, unchanged |
| `--lx-input-bg` | `#ffffff` → `var(--lx-surface)` | `var(--lx-gray-3)` → `var(--lx-surface)` |

A brand with its own accent keeps a white paper card: the generator writes `--lx-surface` and `--lx-surface-raised`
as `#ffffff` for `.sf[data-branded][data-own-greys]` in paper: `ownGreysLight()` writes `#ffffff`, not the paper
white (`--lx-input-bg` follows `--lx-surface`). That keeps a cool-grey brand off a
cream card, and keeps the save-time contrast gate correct: it checks a brand's links against `LIGHT_SURFACE`
(`#ffffff`, `color.rs`), which is still the card such a brand gets. Lullaby's own accent step 11 `#324bc2` on paper
white is 7.07:1.

**Measured pairs.** WCAG contrast ratios. Ground: paper `#f8f6f1`, night `#070b24`. Card: paper `#fffdf7`, night
`#10163a`. Every pair is added to the contrast tests.

| Pair | Paper colour | Paper ratio | Night colour | Night ratio | Minimum |
|---|---|---|---|---|---|
| `fg` on ground | `#0c1240` | 16.53 | `#fbf3e0` | 17.55 | 4.5 |
| `fg` on card | `#0c1240` | 17.55 | `#fbf3e0` | 15.86 | 4.5 |
| `fg-muted` on card | `#4a5075` | 7.66 | `#b9c3ef` | 10.11 | 4.5 |
| `fg-subtle` on card | `#757165` | 4.79 | `#949fd4` | 6.82 | 4.5 |
| `lit` on ground | `#8a5a12` | 5.47 | `#efcf92` | 12.94 | 3 (a mark) |
| `lit` on card | `#8a5a12` | 5.81 | `#efcf92` | 11.70 | 3 (a mark) |
| `ring` on ground | `#5e81fc` | 3.23 | `#6775b7` | 4.44 | 3 |
| `ring` on card | `#5e81fc` | 3.43 | `#6775b7` | 4.01 | 3 |
| input border (`border-strong`) on card | `#8f8a7e` | 3.38 | `#6571b4` | 3.82 | 3 |
| primary label on primary | `#fbf3e0` on `#0c1240` | 16.15 | `#070b24` on `#fbf3e0` | 17.55 | 4.5 |
| primary label on primary hover | `#fbf3e0` on `#1b2463` | 12.84 | `#070b24` on `#e8dbb8` | 14.09 | 4.5 |
| `danger-fg` on card | `#c62a2f` | 5.47 | `#ff6369` | 6.04 | 4.5 |
| `warning-fg` on card | `#8a5300` | 6.22 | `#f5c04a` | 10.45 | 4.5 |

**Paper gold.** Gold sits on the paper ground (the sidebar mark and the phase line's moon); the sky panel's moon is
always night gold, since the panel is night in both themes. `#8a5a12` is the lightest candidate at 4.5:1 or better on
the paper ground and on paper white, so it would
stay legible if a later decision lets gold carry text. The lighter `#9a6a14` reads closer to the night gold but is
4.37:1 on the ground; `#7a4f10` reads as brown.

### The primary: a token of its own

The first plan for Decision 4 was to keep `--lx-solid` and change what Lullaby's default maps it to. The code rules
that out: `--lx-solid` is not only the primary button. It also fills:
- the chosen segment and the selected list row (`soft-kit.tsx`), and the pressed toggle (`soft-kit.css`);
- the active tab (`shadcn/tabs.tsx`);
- checked checkboxes and switches, badges and avatars (through Tailwind's `--color-primary` in `index.css`);
- meters and KPI charts (`panelui/`) and the console's chart series (`Analytics.tsx`);
- the selected sidebar item, the toast and role chips (with `text-primary-foreground`).

Remapping it would turn all of these cream or navy. Decision 3 keeps them on the accent.

So the primary gets three tokens of its own, added to the public list:

| Token | Paper | Night | Inside a frame with its own accent |
|---|---|---|---|
| `--lx-primary` | `#0c1240` | `#fbf3e0` | `var(--lx-solid)` |
| `--lx-primary-hover` | `#1b2463` (1.26:1 against navy) | `#e8dbb8` (1.25:1 against cream; the website's paper white is 1.04:1, too close to show) | `var(--lx-solid-hover)` |
| `--lx-on-primary` | `#fbf3e0` | `#070b24` | `var(--lx-on-solid)` |

The defaults are hex, not `var(--lx-gray-12)`: the frame's brand blocks in `gen-tokens.mjs` redeclare only the
semantic tokens whose value contains `var(`, so hex values are never redeclared on the frame. A brand without its own
accent therefore gets Lullaby's navy and cream, not its grey tint's step 12, and the hover and label always match.

The generator writes one new block after the `.sf[data-branded]` blocks and before the `.light` preview blocks:

```css
.sf[data-branded][data-own-greys] {
  --lx-primary: var(--lx-solid);
  --lx-primary-hover: var(--lx-solid-hover);
  --lx-on-primary: var(--lx-on-solid);
}
```

Its values are references, so they resolve against the frame's accent in whichever theme is active. One block covers
paper, night and the forced-light preview, and no other block declares these tokens on the frame.

**Who reads the primary.** `--lx-solid`, `--lx-solid-hover`, `--lx-on-solid`, `--color-primary` and
`--color-primary-foreground` keep their meaning. Two files read the new tokens:
- `shadcn/button.tsx`, the `default` variant (today `bg-primary text-primary-foreground
  hover:bg-[var(--lx-solid-hover)]`);
- `signin-frame.css`, the operator's `soft` and `outline` button styles (lines 251–266), which today tint from
  `--lx-solid` with `--lx-accent-fg` text. They tint from `--lx-primary` instead, with the text in a frame-internal
  `--sf-primary-fg`. Both of its declarations live in `signin-frame.css`, inside `@layer lullaby`:
  `.sf { --sf-primary-fg: var(--lx-fg) }` and `.sf[data-branded][data-own-greys] { --sf-primary-fg:
  var(--lx-accent-fg) }`. It can't go in the generated block: that block is in `@layer lullaby-tokens`, which comes
  before `lullaby`, so the frame's default would win. A brand without its own accent gets a navy or cream soft and
  outline button that matches the solid one, and a brand with its own accent keeps today's look. A browser test checks
  both, and both pairs join the contrast tests. The hosted outline's filled "soft tile" (`signin-frame.css:300-306`)
  stays.

The split panel (`signin-frame.css:198`) keeps the accent: it shows the brand, not an action.

**Own accent.** `hasOwnGreys` is true when the brand's accent step 9 differs from Lullaby's default in either theme,
and `SignInFrame.tsx` sets `data-own-greys` from it. A grey tint alone keeps step 9 at the default (the tint changes
only the greys), so the flag is false for a tint, a font or a logo, and true for a primary colour. No server field or
attribute is added. `branding.mdx` today describes `data-own-greys` as "a brand with its own grey tint", which is not
what the code computes; the page is corrected to "a brand with its own accent". The emails make the same comparison
(see Emails).

**Aliases.** The public aliases `--primary-fill`, `--primary-fill-pressed` and `--on-primary` (kept for one release for
operators' custom CSS) now point to `--lx-primary`, `--lx-primary-hover` and `--lx-on-primary`, so a stylesheet that
used them for the primary button keeps getting the primary. `--primary` and `--primary-foreground` keep pointing at
`--lx-solid`. The changelog's Changed section lists the three moves.

`--lx-shadow-action` (the coloured glow under the primary) becomes `none` in both themes. The token stays.

### The lit colour

| Token | Paper | Night |
|---|---|---|
| `--lx-lit` | `#8a5a12` | `#efcf92` |

One token, Lullaby's own. It is defined but not public: `publicTokens()` skips it (it stays in `definedNames()`, so the
check's `var()` rule still accepts it), and custom CSS has no promise about it. Two things keep it out of the hosted
frame: the check allows it in three files only, and nothing inside the frame draws a moon.

Allowed in three files (the check enforces it):
- `Sidebar.tsx` (the console and the account center both use it): the current page's mark, a 5px gold dot before the
  page's name over a wash of `--lx-lit` at 10% (`color-mix()` in the component, no new token), and the icon of the
  section holding the current page in gold. The page's text is `--lx-fg` at 500; other pages `--lx-fg-muted`. The
  accent's soft fill the shell has today goes.
- `components/art/HalftoneMoon.tsx`: the lit dots of the moon, on the sky panel and in the sidebar's phase line.
- `components/art/SkyPanel.tsx`: the panel's warm glow behind the moon (the moon itself reads the night value
  through the panel's `dark` class).

The navigation mark belongs to the shell, not the page's content, so it doesn't count against one emphasis per view,
as the website's rule doesn't count the focus ring. Nor does the sky panel: it is the page's picture, above its
content, and holds no control but the page header's own.

### Faces and the type scale

**Faces.** Three tokens, defined but not public (`publicTokens()` skips them, as it skips `--lx-lit`; `check:contracts`
fails if they reach `contracts/tokens.txt`). `'Instrument Sans'` follows the variable name so an email or a page that
finds a static install still matches. Custom CSS
already reads the frame's `--font-sans`, which keeps being written, so integrators need nothing new.

| Token | Value |
|---|---|
| `--lx-font-sans` | `'Instrument Sans Variable', 'Instrument Sans', ui-sans-serif, system-ui, sans-serif` |
| `--lx-font-display` | `'Fraunces Lullaby', 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, serif` |
| `--lx-font-mono` | `'JetBrains Mono Variable', ui-monospace, Menlo, Consolas, monospace` |

The display stack's fallbacks are book serifs close to Fraunces's proportions (Iowan Old Style on Apple systems,
Palatino Linotype on Windows, Georgia elsewhere), so the page looks right while Fraunces loads, and the emails use the
same fallbacks for their heading.

`index.css` declares Tailwind's `--font-sans`, `--font-display` and `--font-mono` in its `@theme inline` block as
`var(--lx-font-sans)` and so on. Each utility then resolves on its element, so inside the hosted frame it picks up the
frame's value. The `body` rule in `index.css` and the frame's root rule in `signin-frame.css` (today
`font-family: var(--font-sans)`) read `var(--lx-font-sans)`.

**Devanagari.** Instrument Sans and Fraunces have no Devanagari, and the stacks name no Devanagari face. The browser
then takes each Devanagari character from the system's own Devanagari face (Kohinoor on Apple systems, Noto Sans
Devanagari on Android and most Linux, Nirmala UI on Windows) and keeps the Latin face for Latin characters, at no byte
cost. A bundled Noto Sans Devanagari subset would cost 60–90 KB on every Hindi page; it is the fallback if a Hindi
baseline shows missing glyphs (see Risks).

**The Fraunces file.** The website loads the full variable Fraunces (118 KB) because its hero sets 96px italic. The
product sets titles from 22 to 32px, never italic, always at weight 500, so it loads one static instance, family name
`Fraunces Lullaby`:
- cut from the `@fontsource-variable/fraunces` 5.3.0 Latin `full` file (the version the site pins) by
  `web/scripts/cut-fraunces.py`, which follows `site/scripts/cut-og-fonts.py` (it reads the package from
  `node_modules` and needs `fonttools` and `brotli`, run by hand; the output is committed);
- every axis pinned: `opsz` 36 (the website's smallest display size), `SOFT` 100 and `WONK` 0 (the website's
  settings), weight 500;
- 17.8 KB measured (KB here is 1024 bytes). Keeping weight as an axis from 400 to 600 would cost 30.4 KB.

Its `@font-face` declares `font-weight: 500`, and `.font-display` sets `font-synthesis-weight: none`, so a stray bold
class can't make the browser fake a bold.

**The console's Fraunces** (settled decision 10). The console and the account center are behind sign-in, outside the
hosted pages' budget, so they load the full variable file with the website's axes:
- `files/fraunces-latin-full-normal.woff2` from the same `@fontsource-variable/fraunces` 5.3.0 (118 KB), committed as
  `web/public/fonts/fraunces-full.woff2`, family `Fraunces Lullaby Full`, `font-weight: 100 900`;
- its `@font-face` sits in `web/src/styles/shell-fonts.css`, imported only by `shell/AppShell.tsx`, so a hosted page
  never requests it (the shell is its own lazily loaded chunk);
- `shell-fonts.css` sets `--lx-font-display` on `:root` to `'Fraunces Lullaby Full', 'Fraunces Lullaby', ` followed
  by the usual fallbacks, so dialogs, sheets and the phone sidebar (portalled outside the shell) get it too, and a
  slow load shows the cut first. Once the shell's chunk has loaded, the override stays for the tab, so the hosted
  frame must always write its own `--lx-font-display` on `.sf`: `frameVars` and `brand_page::frame_vars` write it
  for the unbranded default too, with a test; display text there sets `font-variation-settings: 'SOFT' 100,
  'WONK' 0` and `font-optical-sizing: auto`, so `opsz` follows the size as on the website;
- the weight stays 500 (the type rules don't change), and with Phase 1's caching the file is fetched once.
The cut stays for the hosted pages and is the only Fraunces the byte budget counts.

**Bytes on the hosted pages.** For Latin text the sign-in page loads Instrument Sans (30,092 bytes) and Fraunces
Lullaby (about 18 KB), against Manrope's 24,836 bytes today: about +23 KB, inside the budget. The two files are
committed in `web/public/fonts/` with fixed names (`instrument-sans-latin.woff2`, a copy of
`files/instrument-sans-latin-wght-normal.woff2` from `@fontsource-variable/instrument-sans` 5.3.0, and
`fraunces-lullaby.woff2`), so building `web/` needs no Python and the preload lines can name them. The `@font-face` rules are hand-written in `index.css`
(the package's own CSS is not imported, so no second hashed copy appears): the committed file for the `latin` range,
the package's `latin-ext` file for its range, `unicode-range` values copied from the package.
`@fontsource-variable/instrument-sans` 5.3.0 joins `web/package.json` for the Latin Extended file and as the source of
the committed copy. Every face uses
`font-display: swap`. **Caching.** Today every response without a `public` `Cache-Control`, static files included,
gets `no-store` from `security_headers.rs`, so fonts download again on every full load. Phase 1 serves
`/fonts/*` with `Cache-Control: public, max-age=31536000, immutable` and versioned file names (the content hash's
first eight characters in the name, written by the copy step), with a route test beside `branding_routes_tests.rs`.

From Phase 2, the hosted pages preload both files only when the page's brand font is `default`: `brand_page::render`, which already
rewrites the head of every hosted page, adds two `<link rel="preload" as="font" type="font/woff2" crossorigin>` lines
for that case. A brand with its own font never downloads them.

JetBrains Mono doesn't load on the hosted pages: the generator sets `--lx-font-mono` on `.sf` to the system stack
(`ui-monospace, Menlo, Consolas, monospace`), so the device code, the setup key and the organization setup's slugs keep
a system monospace there. `check:design` sums the two committed files and fails above 86,276 bytes (Manrope's 24,836
plus 61,440).

**An operator's font.** `Font::stack()` stays the text stack. `Font` gains `display_stack()`: Fraunces's stack for
`Font::Default`, and the same value as `stack()` for every other choice, so an operator who picks a font gets it for
titles and text. `frame_vars` (`crates/api/src/brand_page.rs`) and `frameVars` (`web/src/lib/branding.ts`) write
`--lx-font-sans` and `--lx-font-display`, and keep writing `--font-sans` with the text stack, which `branding.mdx`
documents as a frame variable custom CSS may read. `FONT_STACKS` in `branding.ts`
becomes a map from each choice to `{ sans, display }`; its other reader, the branding editor
(`brandEditor.ts:263`), and the `Brand` type gain `fontDisplayStack`, with `branding.test.ts` and
`brandEditor.test.ts` updated. `Font::Custom`'s stack becomes `'Brand Font'` followed by the
default text stack. The frame's font variables are written inline and in the unlayered brand style block, so custom
CSS can read them but not override them on the frame's root, as with every brand variable today; `branding.mdx` says so.

**Manrope goes.** `@fontsource-variable/manrope` leaves `web/package.json`; `@fontsource-variable/jetbrains-mono` 5.3.0
comes in for the console and account center. Every place that names Manrope changes in Phase 1: the font choice's label
in `branding_admin.rs:231` ("Manrope (bundled)") and its hint in `Branding.tsx:454` with `Branding.test.tsx`; the
visual-run mocks (`web/scripts/mocks/branding.mjs`); `operations/branding.mdx:91` and `design/index.mdx:10`; and the
email test `font_stacks_keep_names_and_gain_system_fallbacks`, since `Font::Default.stack()` changes the email's text
font in Phase 1.

**The type scale.** Step names, sizes and line heights stay. The generator's `type` table grows from
`[size, line, tracking]` to `[size, line, tracking, weight]` and writes `--text-{step}--font-weight` into the Tailwind
theme. The face isn't part of a step (Tailwind's theme has no per-step family); the components that draw the Fraunces
steps add `font-display`.

| Step | Size / line | Face | Weight | Tracking |
|---|---|---|---|---|
| `caption` | 12 / 16 | Instrument Sans | 400 | 0 |
| `label` | 13 / 18 | Instrument Sans | 500 | 0 |
| `body-sm` | 14 / 20 | Instrument Sans | 400 | 0 |
| `body` | 15 / 22 | Instrument Sans | 400 | 0 |
| `input` | 16 / 24 | Instrument Sans | 400 | 0 |
| `title-sm` | 18 / 24 | Instrument Sans | 600 | -0.005em (was -0.01em) |
| `title` | 22 / 28 | Fraunces | 500 | -0.01em |
| `heading` | 26 / 32 | Fraunces | 500 | -0.015em (was -0.02em) |
| `display` | 32 / 38 | Fraunces | 500 | -0.02em |

`title-sm` stays in the sans: it names card and section titles in dense console pages, where the website also uses
Instrument Sans 600, and Fraunces's soft serifs blur at 18px on standard-density (1x) screens.

Body stays 15px. Instrument Sans has a lower x-height than Manrope and sets wider (measured from the font files). At
15px its lowercase is about 6% shorter than today's and its lines about 4% longer; at 16px it would match today's
height but run 11% longer, which widens every table column and pushes console rows onto two lines. The website keeps
16px for prose, a difference `surfaces.mdx` records.

**Where Fraunces is drawn.** Each keeps its size and changes face and weight:

| Part | File | Today | After |
|---|---|---|---|
| `SoftPageHeader` | `soft-kit.tsx` | `text-title font-semibold` | `text-display font-display`, on the sky panel |
| `CardHeader` | `soft-kit.tsx` | `heading`, 600 | `heading`, `font-display` |
| `EmptyState` title | `soft-kit.tsx` | `title-sm` (`body` when compact) | `title`, `font-display`; compact keeps `body` in the sans |
| `DialogTitle` | `shadcn/dialog.tsx` | `title`, 600 | `title`, `font-display` |
| `SheetTitle` | `shadcn/sheet.tsx` | `text-base font-medium` | `title`, `font-display` |
| sidebar wordmark | `Logo.tsx` | 600 | `title`, `font-display` |
| hosted wordmark (the name beside the mark when there is no logo) | `SignInFrame.tsx:180` | `text-base font-semibold` | `text-base font-display` |

Those five files may use `font-display`; each drops its `font-semibold` there, and `check:design` fails
`font-display` next to `font-semibold` or `font-bold`.

### Shape: radii, rules and elevation

**Radii.** The steps keep their names. Steps 1–4 keep their values, steps 5 and 6 drop to 16px, and `radius-control`
drops to 8px:

| Token | Today | New | Used for |
|---|---|---|---|
| `radius-1` | 4 | 4 | inline code, checkboxes |
| `radius-2` | 8 | 8 | small controls, tooltips, menu items |
| `radius-3` | 12 | 12 | code blocks, callouts, menus |
| `radius-4` | 16 | 16 | screenshot frames, dialogs, sheets |
| `radius-5` | 24 | 16 | cards (the hosted card) |
| `radius-6` | 28 | 16 | trays |
| `radius-control` | `min(14px × factor, 16px)` | `min(8px × factor, 12px)` | inputs and selects |
| `radius-button`, `radius-full` | pill | pill | buttons, segmented controls, tags |

**Saved corners keep their radii.** An operator's `corners` choice multiplies these by a factor (`square` 0.34,
`subtle` 0.58, `rounded` 1, `pill` 1.17). `rounded` is the default and means Lullaby's corners, so it follows the new
values: the hosted card goes from 24 to 16px and inputs from 14 to 8px. For `square`, `subtle` and `pill`,
the frame keeps today's bases, so a saved choice renders at the same radii as before. The generator writes this
block into `tokens.css` from a `legacyCornerBases` entry in the table (24, 28, 14 and 16px), so the values still live
in one place; nothing is hand-written in `signin-frame.css`:

```css
.sf:is([data-corners='square'], [data-corners='subtle'], [data-corners='pill']) {
  --lx-radius-5: calc(24px * var(--lx-radius-factor));
  --lx-radius-6: calc(28px * var(--lx-radius-factor));
  --lx-radius-control: min(calc(14px * var(--lx-radius-factor)), 16px);
}
```

Emails use radius step 3 (12px) times the factor, which doesn't change.

**Tailwind's own radius names.** 40 class names in 24 files use Tailwind's `rounded-xl`, `rounded-2xl` and
`rounded-3xl`, hosted steps among them; they ignore the factor and the steps. Phase 2 maps them in `index.css`'s
`@theme` (`--radius-xl` to step 3, `--radius-2xl` to step 4, `--radius-3xl` to step 5), so they follow the table
without touching the 24 files, and `check:design` fails new uses. The check's radius message
(`check-design.mjs:187`) lists the new pixel values.

**Rules instead of cards** in the console and account center:
- `--lx-shadow-raised` becomes `0 0 0 1px var(--lx-border)`: a hairline with no blur, so the parts that still draw a
  card (the account center's settings cards, a dialog's body) get an edge, not a lift. Parts that gain a real border
  in this design (outline buttons, select triggers, `Keycap`) stop using `shadow-raised`, so they don't get two edges.
- `SoftSection` (in `soft-kit.tsx`, used by most console screens) is restyled in place: a 1px top rule in
  `--lx-border-interactive` (the website's strong rule), its title in `title-sm`, an optional description in
  `body-sm` muted, then the content on the page ground, and its `footnote` under the content in `body-sm` muted. Its
  props don't change.
- Rows inside a section are separated by 1px `--lx-border` rules. `SoftList` and `SoftListRow` drop their tray and
  rounded ground; `SoftRows` already draws rules.
- `--lx-shadow-popover` and `--lx-shadow-dialog` keep their shadows: menus, selects, dialogs and sheets are overlays.
  `--lx-shadow-inset` becomes `none`: inputs get a border instead.
- `Tray` becomes a ruled block with no fill in the console; on the hosted card it stays a filled group
  (`--lx-tray`, `--lx-tray-strong`, unchanged).

**The hosted card keeps its elevation input.** The card draws its own shadow (`.sf__card` in `signin-frame.css`), not
`shadow-raised`, and the operator's `elevation` input chooses between `raised` (the default: today's soft shadow and
inner line) and `flush` (the inner line only). Both keep their meaning and values. The hosted default is therefore the
one card in the product that keeps a shadow: it sits alone on the page, where a lift reads as "this is the form".

**Inputs.** Inputs stop being filled pills: `--lx-input-bg` (now the card colour) with a 1px `--lx-border-strong`
border (3.38:1 paper, 3.82:1 night; the border identifies the control), `radius-control` corners, the 16px `input`
step. On the hosted card, `signin-frame.css` line 282 changes from `--lx-border-interactive` (about 1.4:1 today, under
the 3:1 rule) to `--lx-border-strong`. Hosted inputs keep `--lx-input-height` (52px; only `signin-frame.css` reads it);
console and account inputs use `control-md` (44px). Focus shows the same accent ring as today.

For a brand with its own colours, step 8 is generated, and the generator now nudges it to 3:1 (see Colour), so the
border holds for every brand, including those saved before this release.

**Hover.** Links and text actions (`TextAction` in `soft-kit.tsx`, restyled in Phase 2) change colour
(`--lx-fg-muted` to `--lx-fg`) and nudge their arrow 3px. Table rows
and menu items keep the translucent `--lx-hover` fill: a row you can open needs a target you can see. Nothing else
gets a background on hover.

### Components

Parts whose look changes. Parts not listed only pick up new token values. Notes follow the table.

| Part | Today | After |
|---|---|---|
| `Button` default | accent pill with a coloured glow | `--lx-primary` pill, no glow |
| `Button` outline, secondary (`shadcn/button.tsx`) | outline: surface pill with `shadow-raised`; secondary: filled grey pill | transparent pill, 1px `--lx-border-strong` edge |
| `Input`, `Textarea`, `Select` trigger, `InputGroup` | filled pill, inset shadow | bordered field, `radius-control` |
| `SegmentedControl` | filled tray, accent chosen segment | 1px `--lx-border` outline, chosen segment `--lx-solid` |
| `Tabs` | accent block on the active tab | 2px `--lx-fg` underline, active text `--lx-fg` |
| `Card` | raised, 24px | hairline, 16px |
| `SoftPageHeader` | Manrope `title` 600 | Fraunces `display` 500 on the sky panel, no rule (see [The sky panel](#the-sky-panel)) |
| `CardHeader` (hosted) | Manrope `heading` 600 | Fraunces `heading` 500 (the brand's font when set) |
| `DialogTitle`, `SheetTitle` | `title` 600; `SheetTitle` `text-base` 500 | Fraunces `title` 500 |
| `EmptyState` | `title-sm` title, text, action (compact: `body`); no icon, no tray | Fraunces `title`, text muted, one action; no moon (note 1) |
| `TintTag` | coloured pill in four tones | neutral pill by default; for labels a person set |
| `StatusDot` | dot and word | unchanged until Phase 5, then replaced by `StatusText` and deleted |
| `Table` | 56px rows on a raised card | 44px rows, 1px rules, `label` header in muted, no card, `tabular-nums` |
| `DropdownMenu` | `radius-2` items, destructive items inline | `radius-3` menu, destructive item last after a separator, in `--lx-danger-fg` |
| `Tooltip` | `--lx-surface-raised` with a shadow | `--lx-fg` fill with `--lx-bg` text, no shadow |
| `Notice`, `ErrorMessage` | soft filled block | 2px leading rule in the status colour, text on the ground (note 2) |
| `Keycap` | Manrope, raised | Instrument Sans `label`, `radius-1`, 1px `--lx-border-strong` edge |
| inline code, code blocks | no rule; browser monospace | a new `@layer base` rule in `index.css` for `code` and `pre`: JetBrains Mono, `radius-1` inline, `radius-3` blocks |

1. `EmptyState` draws no moon: every console and account page already has the sky panel's (one moon per view), and
   the hosted frame has none (`OrgSetupSteps.tsx`, a hosted step, uses `EmptyState`).
2. `Notice` and `ErrorMessage` keep their `role`, icon and wording.

**New kit parts** (internal names, not public). `HalftoneMoon` arrives in Phase 2; `StatusText` and `RowActions` in
Phase 5.

- `HalftoneMoon` (`web/src/components/art/HalftoneMoon.tsx`): the website's halftone moon as a static SVG, `aria-hidden`.
  A copy of `site/components/landing/halftone-moon.tsx` (62 lines), not shared: `web/` and `site/` are separate
  packages. Colours become tokens: the lit dots are `--lx-lit` (one colour; the website's cream-to-gold gradient has no
  paper version), the unlit dots `--lx-fg-muted` at 0.32 opacity (the website's lavender at the same opacity), and the
  disc `--lx-bg` (on the panel, its night value). It takes `lit` (0 to 1) and `waxing`, and `cell` (the dot pitch,
  so the 20px moon in the sidebar draws a few dozen dots, not 300). Its dot list is computed once per value
  (`useMemo`).
- `lib/moon.ts`: `moonPhase(date)` returns the lit fraction, whether it is waxing, and the phase's name (New moon,
  Waxing crescent, First quarter, Waxing gibbous, Full moon, Waning gibbous, Last quarter, Waning crescent). It counts
  the mean synodic month (29.530588853 days) from the new moon of 6 January 2000 at 18:14 UTC. That can be up to
  about 14 hours from the true phase, so near a boundary the name can differ from an almanac's by a day; the picture
  can't show the difference. The moon is drawn as seen from the northern hemisphere, by choice: the console has no
  idea where its reader is.
- `StatusText({ tone, children })`: a word in a status colour, no dot. Tones: `neutral` (`--lx-fg-muted`), `danger`,
  `warning`, `success`, `info`. Colour only the exception. Each `StatusDot` call site maps by tone: `positive` and
  `neutral` become `neutral` (every `positive` use today marks the normal state: Active, Enabled, configured,
  verified, healthy, MFA on), `warning` stays `warning`, `error` becomes `danger`, `blue` becomes `info`. The eleven
  call sites are in `Users.tsx`, `UserDetail.tsx`, `user-parts/SecurityTab.tsx`, `Providers.tsx`, `Overview.tsx`,
  `Secrets.tsx` and `ImpersonationLogs.tsx` (which maps its own `state.tone` the same way).
- `RowActions({ label, actions })`: given the row's actions, each with whether the viewer may use it, it draws one
  icon button (24px target, accessible name "Actions for {label}") opening a `DropdownMenu` when two or more are
  allowed, a `TextAction` when one is, and nothing when none is. Items are the row's actions in their current order, each behind the check the screen makes today (`allow(…)` in
  `Users.tsx` and `UserDetail.tsx`, the screen's own capability or role test elsewhere); a destructive item goes last
  after a separator. An action that asked for
  confirmation opens the same `ConfirmDialog` with the same step-up proof.

### The console shell

The shell is shadcn's sidebar-08 block (settled decision 9), built in the current look on branch
`console/sidebar-shell` (PR #6, not yet merged): the vendored `shadcn/sidebar.tsx`, `collapsible.tsx` and
`breadcrumb.tsx`, `Sidebar.tsx`, `shell/AppShell.tsx`, `shell/page-frame.tsx` and the page list in `shell/nav.ts`.
This design changes how it looks and where the bar sits, not what it holds: no section, page, permission check or
accessible name changes (the colour mode keeps its labels System, Light and Dark), and `shell/nav.test.tsx` keeps
passing unchanged.

- **Grounds.** The sidebar sits on the page ground (`--lx-bg`); the page sits on an inset panel of `--lx-surface`
  with no shadow (in night, height is a lighter surface) and a 1px `--lx-border` edge, since in paper the two grounds
  are 1.03:1 apart. The `sidebar-*` colour utilities in `index.css` are remapped, and `SidebarInset`'s own
  `bg-background` and `shadow-raised` (`shadcn/sidebar.tsx`) change to `bg-card` and the edge; `UPSTREAM.md` records
  both.
- **Header.** The deployment's mark and name, the name in Fraunces `title` at 500 through `Logo.tsx`, and the
  environment badge (`EnvironmentBadge.tsx`), which stays a tag in its status colour: it is a warning. An operator's
  logo shows as today.
- **Sections.** Overview, People, Apps, Security, Activity, Deployment and Your account, each a row with its icon,
  name (sans, `body`, 500) and chevron, its pages under it on a 1px `--lx-border` rule. The section holding the
  current page opens by itself. *Amended 2026-12-06:* the sections are split across three tabs (see [Sidebar tabs and
  quick search](#sidebar-tabs-and-quick-search)), which replace the group labels ("Console", "Account"); the account
  pages are a flat list under You rather than a section.
- **The current page.** The gold mark (see [The lit colour](#the-lit-colour)); `aria-current="page"` stays. Hover is
  `--lx-hover` and `--lx-fg`.
- **The phase line.** Above the account menu: a 20px `HalftoneMoon` at tonight's phase and its name with "tonight"
  ("Waning crescent tonight") in `caption` `--lx-fg-muted`. Plain text, not a control; the moon is `aria-hidden`.
- **Account menu.** The footer row: the initials disc (`--lx-fill`, `--lx-fg`; today it is the solid accent), the
  name and email, and a menu with Your account, the colour mode (System, Light, Dark) and Sign out.
- **The bar moves into the scroll area.** Today the bar (`AppShell.tsx`) sits above `PageFrame`'s scrolling `main`.
  It moves inside `main` as its first child, `sticky top-0`, 56px tall, so the sky panel can run under it:
  `PageFrame`'s `main` holds the bar, then the panel (pulled up 56px under the bar), then the page column. While the
  panel is under it, the bar is transparent and draws in the panel's colours. A 1px sentinel at the top of the
  panel's dotted edge is observed (`IntersectionObserver`, `root` the `main`, `rootMargin: '-56px 0px 0px 0px'`); when
  it passes under the bar, the bar gets `data-scrolled`, and CSS gives it the inset's ground, `--lx-fg` and a 1px
  `--lx-border` rule under it. So the bar changes before the dotted edge reaches it. No scroll listener and no blur;
  where `IntersectionObserver` is missing (jsdom), the bar stays in its scrolled look.
- **Not in this design**, though the mocks drew them: the Pinned group (no feature behind it). *Amended 2026-12-06:* the
  "Jump to…" search is now built, as the quick search below.
- **Page width and grid**: unchanged.

### Sidebar tabs and quick search

Decided by the founder on 2026-12-06, after seeing Board UI's sidebar. It changes how the sidebar's pages are grouped
and found; no page, route, permission or accessible name changes.

- **Three tabs**, in a strip in `SidebarHeader` under the logo row (`shell/NavTabs.tsx`, from the vendored `Tabs`, a
  real tab panel): **Console** (Overview, People, Apps, Deployment), **Security** (Security, Activity) and **You** (the
  account pages, a flat list; every page and label stays). The assignment is the `tab` of each section in
  `shell/nav.ts`, beside `navTabs` (id, label, icon).
- **Who sees what.** Role rules are unchanged: a tab shows only when it has a visible section. A person who is not a
  console member sees only You, and then no strip is drawn, just the list.
- **Which tab shows.** The route decides: a Security page selects Security. Clicking a tab only switches the list and
  does not navigate; the next route change resets the tab to the route's. Arrow keys move between tabs, Enter or
  Space picks one.
- **The strip.** The current tab is a pill (`--lx-fill`, a 1px `--lx-border` ring) with its icon and name; the
  others are 40px icon buttons with an accessible name and a tooltip. The pill is Base UI's `Tabs.Indicator` and
  slides between tabs in `--lx-duration-base` with `--lx-ease-out`.
- **The lists.** Switching fades the new list in with a 12px slide from the side its tab is on, and the old list out
  the other way in `--lx-duration-exit`. With reduced motion the lists swap with no movement and the pill jumps.
- **Collapsed and phone.** The sidebar is off-canvas (it hides whole, it has no icon rail) and a sheet below 768px; the
  strip and the lists are the same in both, and choosing a page closes the sheet.
- **Quick search.** A button under the strip, drawn as a field ("Search pages", with ⌘K, or Ctrl K elsewhere, in a
  `kbd` with tabular figures), and the shortcut itself open a dialog (`shell/QuickSearch.tsx`) with a search field and
  a combobox over every page the person can open, across all tabs, each with its tab and section as a muted hint. The
  shortcut is ignored while focus is in a field or an editor, unless the dialog is open. Arrow keys move, Enter opens
  the page and closes, Escape closes. Nothing matching says "No page matches “x”." Pages only: no users, apps or other
  records.

### The sky panel

Each console and account page opens on a panel of the website's night sky, with the page title on it (settled
decisions 8 and 12). With the sidebar's phase line it is the product's only ornament, and it never appears on the
hosted pages or in emails.

- **Night in both themes.** The panel's wrapper carries the `dark` class. `tokens.css`'s `.dark` block redefines
  every colour token for its subtree and Tailwind's `dark:` variant matches `.dark *`, so everything on the panel
  (the moon's `--lx-lit`, the title's `--lx-fg`, the primary, a back chevron, tags) draws in night colours with no
  per-part rule, and the primary keeps its few readers.
- **What it draws**, each layer `aria-hidden`: a vertical gradient through the website's sky, the table's site group
  (`--lx-gray-1` night `#070b24`, `--lx-site-sky` `#0f1647`, a new `--lx-site-horizon` `#142090`, `--lx-site-dusk`
  `#2238c8`); a warm glow of `--lx-lit` at 13% behind the moon; about 130 stars from a fixed, seeded list (so
  screenshots don't vary); the `HalftoneMoon` at tonight's phase (`moonPhase(new Date())`, settled decision 11) with
  no disc behind it; and a lower edge that breaks into halftone dots over 56px. The dots take the inset's own ground:
  the shell sets `--lx-sky-edge: var(--lx-surface)` on the inset, outside the `dark` wrapper, so the variable carries
  the page theme's surface into the panel.
- **The header on it.** `PageFrame` provides a portal target in the panel; `SoftPageHeader` renders its title,
  subtitle, back link and actions into it (today's claim only counts headers; it now also moves the header there).
  The title is Fraunces `display` in `--lx-fg`, with no rule under it; the subtitle `body` in `--lx-site-lede`. A page
  without a `SoftPageHeader` gets the fallback title there. The header stays a sibling of the decorative layers, so
  the `h1` and the actions stay in the accessibility tree (`aria-hidden` sits on the layers only).
- **Size.** At least 240px tall at 1024px and wider, 200px below; it grows with its header rather than clipping it.
  The header sits at the bottom, above the dotted edge. The moon (120px, 64px below 768px) sits at the top right,
  clear of the header; below 768px the actions wrap under the subtitle. The panel scrolls away with the page; it costs
  about five 44px rows above the fold, the price of decisions 8 and 12.
- **Contrast on the panel.** Text measured against the lightest stop it can sit on (`#2238c8`, where the header is):
  cream 7.7:1, the lede 5.4:1, gold 5.7:1. Night's focus ring (`#6775b7`, 1.95:1), its outline-button edge (1.85:1)
  and `danger-fg` (2.9:1) fail there, so the panel sets its own: `--lx-ring` and the outline edge are cream (7.7:1 or
  better). A destructive action never sits on the panel: `SoftPageHeader` refuses `variant="destructive"` actions in
  development, and the restyle phases move the ones that exist (today `TrustedDevices.tsx`'s "Remove all") into the
  page. Every pair on the panel joins the measured-pairs table and `tokens.contrast.test.ts`.
- **One moon per view.** The panel's is the only moon on the page; `EmptyState` draws none.
- **Stable screenshots.** The visual run fixes the date the moon reads: `shots.mjs` sets the page's clock
  (Playwright's `page.clock.setFixedTime`) to `VISUAL_DATE`, `2026-11-02T21:00:00Z` (before `setup.mjs`'s
  `expires_at` of 2026-11-08), and the four mock files that compute `now` (`account.mjs`, `console.mjs`,
  `fixtures.mjs`, `w2c.mjs`) count from it.
- **Motion.** Nothing moves.
- **Cost.** One SVG of stars and the memoised moon (about 300 circles), drawn once per page. `SkyPanel` is imported
  only by `shell/page-frame.tsx`, and `HalftoneMoon` only by `SkyPanel.tsx` and `Sidebar.tsx`.
- **Tokens.** The panel reads the site group, which the generator also writes into `tokens.css` for this purpose;
  `publicTokens()` skips `--lx-site-*` as it skips `--lx-lit`. The check allows `--lx-site-*` under `web/src` only in
  `SkyPanel.tsx` and `soft-kit.tsx` (the subtitle).

### Console and account screens

The console is the 26 screens in `web/src/pages/dashboard/`, with their parts in `user-parts/` and
`web/src/components/dashboard/`. The account center is `web/src/pages/account/`, with `_parts/` and
`web/src/components/org/`. Both are reworked in two steps.

**The restyle** (Phases 3 and 4; looks only, so no test that finds an element by role or name changes):
1. The page title is `SoftPageHeader` on the sky panel; a destructive header action moves into the page.
2. Raised cards give way to the restyled `SoftSection`; the account center keeps cards only for its settings groups,
   as hairline cards.
3. Tables lose their card and take 44px ruled rows and `label` headers.
4. Empty lists use the new `EmptyState`.

Screens with their own pieces: Overview's KPIs sit on the page ground separated by vertical rules, numerals in
`--lx-fg`, charts on `--lx-solid`. The Branding preview shows the hosted frame as it will be, including the navy or
cream primary for a brand without its own accent. User detail's danger zone is the last section, its rule in
`--lx-danger-fg`.

**The row layout** (Phase 5, both surfaces, its own tests and changelog line):

5. **Row actions.** Count the actions the viewer may use in a row. Two or more: one `RowActions` menu. One: a labelled
   `TextAction` at the row's end ("Revoke", "Remove"), so a single action never hides behind a menu. None: nothing.
   The row's main target stays a link on its name where it has one (`Users.tsx` opens `UserDetail`). An icon button
   that isn't a row action (copy, a dialog's close) stays. The rule lives in `RowActions`: it takes each action with
   its permission result and draws the menu, the `TextAction` or nothing, so the screens don't each rebuild it. The
   Phase 5 PR lists the rows it changes; the console's Users, Applications, Groups, Roles and scopes and Providers
   screens, and the account center's API keys, Credentials, Security and organization tabs, have the most today.

6. **Roles as text.** The Owner role (`isOwnerRole()` in `consoleRoles.ts:44`; `consoleRoleLabel` labels it "Owner") in
   `--lx-fg` at 500; every other role in `--lx-fg-muted`. No pills.
7. **Status as words**, through `StatusText` and its mapping.

### The hosted pages' default look

What an unbranded deployment's sign-in pages show after this change:
- paper or night by the visitor's system, as today;
- the card on the page ground with 16px corners and its `raised` shadow;
- the card heading in Fraunces `heading`, everything else in Instrument Sans;
- the navy (paper) or cream (night) primary;
- bordered 52px inputs with 8px corners;
- links and the focus ring in the accent;
- no art and no gold.

`EmailChangeConfirm.tsx` renders inside the frame, so it changes with the hosted pages in Phase 6.
`signin-frame.css` changes values and the readers named above (fonts, the primary's soft and outline styles, the input
border, the corner bases). Part names, states, variants and frame attributes stay, so custom CSS that targets
`[data-lx-part]` keeps applying to the same parts.

### Emails

All in `crates/common/src/email.rs`:

- **Text.** A default brand's email already gets `Font::Default.stack()` through `EmailLook::font_stack`, with system
  fallbacks appended by `font_family()`; after Phase 1 that stack names Instrument Sans. Most mail clients don't load
  web fonts, so most readers see a system font, as they do today. `DEFAULT_FONT`, used when the stack is empty
  and when sanitising drops every name in it, becomes `"Instrument Sans"`.
- **The heading.** An email has one heading: the product name at the top, drawn when there is no logo (the `lx-text`
  span at 20px). `EmailLook` and `Palette` gain `heading_font_stack: String`. `from_scales` gains a
  `heading_font_stack` parameter, filled from `display_stack()` at its one caller (`branding_runtime.rs:312`) and in
  its five test calls. For
  `Font::Default` that is Fraunces followed by its book-serif fallbacks; mail can't load Fraunces, so readers see Iowan
  Old Style, Palatino Linotype or Georgia. For other fonts it is the brand's stack. It passes through `font_family()`
  like the text stack, and the `hostile_look` injection test gains a hostile value in the new field. The span uses it at weight 500 instead of 700 (a book
  serif at 700 reads heavy). When it is empty, the span uses the text stack, so an `EmailLook` built by hand renders
  as before.
- **Neutrals** (`mod neutral`, made `pub(crate)` so the colour test can read it): `CARD` `#ffffff` → `#fffdf7`; `INK_DARK` `#f4eedf` → `#fbf3e0`; `MUTED_DARK`
  `#aab0d6` → `#b9c3ef`; `HAIRLINE_DARK` `#1b2250` → `#202542`. `INK`, `MUTED`, `HAIRLINE`, `PAGE`, `PAGE_DARK` and
  `CARD_DARK` keep their values. The card keeps its hairline border and has no shadow.
- **The button.** `email.rs` imports `DEFAULT_PRIMARY` and `DEFAULT_PRIMARY_DARK` from `branding.rs`. When the look's
  step 9 equals both (the same "either theme differs" test as `data-own-greys`, so a brand that set only a dark
  colour counts as having its own accent in both modes), the button is navy `#0c1240` with a cream `#fbf3e0` label in
  light mode (16.15:1) and cream `#fbf3e0` with an ink `#070b24` label in dark mode (17.55:1). Otherwise it is the
  brand's step 9 and its label, as today. `DEFAULT_BUTTON`, `DEFAULT_ON_BUTTON`, `DEFAULT_BUTTON_DARK`, `DEFAULT_ON_BUTTON_DARK` and `Palette::lullaby()`
  change to the navy, cream and ink values, and `Palette::of` replaces the label with the button when it replaces the
  fill. Links stay accent step 11. The button gains a 1px border in its own label colour at 40% over the fill, so it
  keeps an edge in clients that force-invert colours (Gmail's apps). Mail needs solid hex, so the border is computed
  in Rust (the label mixed 40% over the fill) and the result joins the allowed set of
  `every_colour_in_every_mail_is_the_looks_or_a_neutral`.
- **Dark mode** keeps its mechanism (the `prefers-color-scheme` block and its `[data-ogsc]`/`[data-ogsb]` twins) with
  the neutrals above.
- No gold and no art in email.

The email's neutrals are grey steps of `default_scales()` (ink 12, muted 11, hairline 6, page 1). The existing
`the_default_look_is_lullabys_own_scales` test in `email.rs` is extended to assert each `neutral` constant equals its
step. The email tests assert with `contains`, not snapshots; Phase 6 extends them to the new colours, the border and
the heading stack.

### The website reads the table

`gen-tokens.mjs` writes `site/app/lx-tokens.css`:
- `:root` holds the paper values; `.dark` and `.lx-night` hold the night values: every Layer 1 token (the raw scales of
  `docs/designs/design-system.md`), the semantic tokens, the primary and lit tokens, radii, space, motion, and the
  `--lx-density` and `--lx-radius-factor` the space and radius values reference. It leaves out the hosted-frame
  blocks, the aliases, the Tailwind theme, and the faces (the site loads its own font files through `next/font/local`
  under its own variable names).
- A `site` group in the table holds the website's values with no product job (the `--lx-site-*` rows below). They are
  written only to `lx-tokens.css` and are not public.

`site/app/layout.tsx` imports `lx-tokens.css` before `global.css`. The landing's root element
(`site/components/landing/landing-page.tsx:30`) gets the `lx-night` class (it is always night). `lx-tokens.css` has no
reduced-motion block: the site keeps its own. `landing.module.css` keeps its local names, so none of its rules change, and points each at the
table. No value changes:

| Landing name | Reads | Value |
|---|---|---|
| `--ink` | `--lx-gray-1` | `#070b24` |
| `--below` | `--lx-site-below` | `#0b1035` |
| `--sky` | `--lx-site-sky` | `#0f1647` |
| `--dusk` | `--lx-site-dusk` | `#2238c8` |
| `--cream` | `--lx-gray-12` | `#fbf3e0` |
| `--paper` | `--lx-site-paper` | `#fffdf7` |
| `--gold` | `--lx-lit` | `#efcf92` |
| `--gold-deep` | `--lx-site-gold-deep` | `#e2b874` |
| `--text` | `--lx-site-text` | `#dfe3f7` |
| `--lede` | `--lx-site-lede` | `#c6cdf1` |
| `--body` | `--lx-gray-11` | `#b9c3ef` |
| `--muted` | `--lx-gray-10` | `#949fd4` |
| `--faint` | `--lx-site-faint` | `#4a5490` |
| `--lavender` | `--lx-accent-9` | `#8fa2ff` |
| `--line` | `--lx-site-line` | `rgb(182 196 253 / 0.14)`, translucent as today, since it sits on three grounds |
| `--line-strong` | `--lx-site-line-strong` | `rgb(182 196 253 / 0.28)` |
| `--surface` | `--lx-site-surface` | `rgb(4 6 26 / 0.55)` |
| `--nav-ground` | `--lx-site-chrome` | `rgb(4 6 26)` |
| `--dur-press` | `--lx-duration-fast` | 120ms |
| `--dur-base` | `--lx-duration-base` | 200ms |
| `--dur-exit` | `--lx-duration-exit` | 140ms |
| `--ease-out` | `--lx-ease-out` | `cubic-bezier(0.23, 1, 0.32, 1)` |
| `--ease-standard` | `--lx-ease-standard` | `cubic-bezier(0.2, 0, 0, 1)` |

The landing's layout values (`--gutter`, `--col`, `--nav-h`, `--rule-gap`, `--head-gap`, `--section-end`) stay local:
they describe its grid. Its gold focus outline stays gold; the website keeps its own focus rule, recorded in
`surfaces.mdx`. `global.css` maps Fumadocs's colours and its own `--lx-*` values to the table; the full mapping is in Phase 7.
The docs pages' colours move to the product's paper and night values; the Phase 7 PR shows them before and after.
After Phase 7 every `--lx-*` name the site reads comes from `lx-tokens.css`; values that describe the site's own
layout are renamed `--site-*`, and `check:design` fails a site CSS file that declares an `--lx-*` variable.

`gen-tokens.mjs --check` compares both outputs. When `../site/app` doesn't exist (the Docker image's web stage copies
only `web/`, `contracts/` and one docs page), it skips the website output, as the skill check already skips when
`../scripts/` is missing. The site's build doesn't run the generator; a contributor who changes the table and doesn't
run it fails `check:design` in `web/`.

### The checks

`web/scripts/check-design.mjs` gains the rules below. Each names its pattern and scope; every rule skips the
generated `styles/tokens.css`.
- **Faces** (`.tsx` under `web/src`, matching class tokens `/(?<![\w-])font-(display|serif)(?![\w-])/`, so the CSS
  property `font-display:` in an `@font-face` never matches): only in `soft-kit.tsx`, `shadcn/dialog.tsx`,
  `shadcn/sheet.tsx`, `Logo.tsx` and `SignInFrame.tsx`; `font-display` never in the same class string as
  `font-semibold` or `font-bold`; no raw `font-[…]` or `font-family` in a component, except the three that exist today: `SignInFrame.tsx`'s `@font-face` for the operator's uploaded font, and
  the `inherit` in `ToastHost.tsx` and in `soft-kit.tsx`'s `Keycap`. `font-mono` is not checked: it is the code face,
  used in about a hundred places for ids, keys and codes.
- **Lit** (`.tsx`, `.ts` and `.css` under `web/src`, `/--lx-lit\b/`): only in `Sidebar.tsx`,
  `components/art/HalftoneMoon.tsx` and `components/art/SkyPanel.tsx`; an import of `HalftoneMoon` only in
  `SkyPanel.tsx` and `Sidebar.tsx`, of `SkyPanel` only in `shell/page-frame.tsx`, and of `shell-fonts.css` only in
  `shell/AppShell.tsx`.
- **Primary** (same scope, `/--lx-(primary|primary-hover|on-primary)\b/`): only in `shadcn/button.tsx` and
  `signin-frame.css`.
- **Tailwind radius names** (`.tsx`, `/(?<![\w-])rounded-(xl|2xl|3xl)(?![\w-])/`): new uses fail; today's are in the
  baseline until the screens' phases replace them.
- **Font byte budget:** `instrument-sans-latin.woff2` and `fraunces-lullaby.woff2` (named, not the folder, since
  `fraunces-full.woff2` sits beside them) together at most 86,276 bytes.
- **Site tokens** (same scope as Lit, `/--lx-site-/`): only in `components/art/SkyPanel.tsx` and `soft-kit.tsx`.
- **Outputs:** `tokens.css` and `lx-tokens.css` fresh.

The Rust test `default_scales_match_the_web_token_table` is extended in Phase 1 to the night greys and to the font
stacks (`Font::Default.stack()`, `display_stack()`), and in Phase 6 to the paper white card and the primary pairs
against `email.rs`'s `neutral` and button constants. The contrast tests in `color.rs` gain every measured pair; `web/`
has no token contrast test today, so Phase 1 adds `web/src/styles/tokens.contrast.test.ts`, which reads the values
from the generated `tokens.css` and checks every measured pair in both themes. A generator test asserts grey step 8
reaches 3:1 for a spread of primary colours and tints. The axe scan in the visual run still reports no new serious or
critical violation.

### Visual baselines

Every baseline in `web/tests/visual/baselines` changes. Each phase regenerates the baselines of what it changes
(`node scripts/shots.mjs --visual --check`, the diff images read and attached to the PR, then `--update`). The hosted
pages' baselines are taken in English and Hindi, paper and night. The visual run has no Hindi today: Phase 6 adds a
`locale` field to the hosted states in `web/tests/visual/states.mjs` and Hindi copies of the sign-in, code and
password steps, and `shots.mjs` (which hard-codes `locale: 'en-US'` at line 210) reads it. The run's branded mocks
read generated scales from `web/scripts/mocks/scales.json`, which nothing re-records; Phase 1 adds a Rust test that
writes it from the generator when `UPDATE_MOCKS=1` is set and fails when it is stale, following the repo's `UPDATE_*`
tests.

### Contracts and the changelog

- **Public names added** (`UPDATE_CONTRACTS=1 node scripts/export-contracts.mjs` from `web/`; the diff of
  `contracts/tokens.txt` is part of the review): `--lx-primary`,
  `--lx-primary-hover`, `--lx-on-primary`. `--lx-lit`, the three `--lx-font-*` tokens and the `--lx-site-*` values are
  defined but not public.
- **Nothing removed or renamed.** `--lx-solid` keeps its meaning; `--lx-shadow-action` and `--lx-shadow-inset` keep
  their names with the value `none`; the frame keeps writing `--font-sans`. `StatusDot` is internal.
- **Changelog, Unreleased:**
  - *Behaviour:* the new look on every surface Lullaby draws (faces, palette, primary, shapes); the exceptions of Goal
    10 for branded deployments; stored scales from older generator versions are regenerated, so a stored default
    brand gets the current defaults and a brand's grey step 8 reaches 3:1; hosted inputs are bordered. A second line in Phase 5: row actions move into
    one menu per row, roles show as text and statuses as words. A third in Phase 6 for the emails.
  - *Added:* the three primary tokens.
  - *Changed:* `font = "default"` means Instrument Sans with Fraunces titles (was Manrope); the aliases
    `--primary-fill`, `--primary-fill-pressed` and `--on-primary` point to the primary.
- **Docs:** the operator branding docs say what `default` now means and that `rounded` follows Lullaby's corners;
  the alias table in `design/branding.mdx` (lines 265–267) shows the three aliases' new targets.

### The rules pages

The design pages change in the same PRs as the code they describe (governance: a page and its code change together),
and `node scripts/gen-agent-skill.mjs` regenerates the skill in each. The website deploys on every push to `main` that
touches `site/` (`.github/workflows/site.yml`), before the release that carries the code, so each changed page opens
with a callout: "Applies from the next release." The release PR removes the callouts.

| Page | What changes |
|---|---|
| `principles.mdx` | adds "One emphasis per view" and "Rules, not boxes"; "No gradients" gains its one exception, the sky panel, a picture rather than a surface |
| `surfaces.mdx` | the website reads the same table; its prose size and focus rule are its own |
| `colour.mdx` | night and paper; the primary tokens; the lit colour and its places; the sky panel's tokens; the measured pairs |
| `type.mdx` | three faces, the steps with face and weight, Devanagari, "Fraunces only through the steps" |
| `space-and-radius.mdx` | the radius values, inputs at 8px, saved corners, rules instead of cards |
| `elevation-and-motion.mdx` | shadows only on overlays and the hosted card; motion unchanged |
| `components.mdx` | the components table, the new parts, `StatusDot` retired (Phase 5) |
| `patterns.mdx` | ruled tables; row actions behind one menu; colour only the exceptional status; empty states (title, one line, one action); the sky panel |
| `branding.mdx` | `data-own-greys` described as the code computes it; the primary rule; `default` font; `rounded` follows Lullaby's corners; the frame never shows lit |
| `emails.mdx` | the paper white card, the heading stack, the unbranded navy button |
| `accessibility.mdx` | input borders at 3:1; the measured pairs |

--------------------------------------------------------------------------------

## Alternatives considered

### Keep the soft look on the hosted default, or offer the new look as opt-in

**Pros:** no unbranded deployment changes look on upgrade; operators choose when. **Cons:** the first Lullaby screen
most people see keeps the old look; an opt-in is a new operator input, which the Non-goals rule out; two hosted looks
double the visual baselines and the rules pages. **Rejected:** Decision 1 chose the new default for everyone, and the
changelog's Behaviour section is the repo's tool for exactly this kind of default change.

### Restyle only, and keep per-row buttons, role pills and status dots

**Pros:** no change to how a person reaches an action; no test rewrites; Phase 5 disappears. **Cons:** the three
things the problem names as making the console look like an admin template stay; a red delete button on every row
keeps drawing the eye to the most dangerous action. **Rejected:** Goal 7, approved with the goals. The change is kept
apart in Phase 5 so it can be reviewed, and reverted, on its own.

### Keep `--lx-solid` and remap it to cream and navy

**Pros:** no new public tokens. **Cons:** `--lx-solid` also fills selections, checkboxes, tabs, meters and charts, so
all of them would turn cream or navy. **Rejected:** it breaks Decision 3; three added tokens cost less than moving
every selection use to a new name.

### A server-computed flag for "the brand set a primary colour"

**Pros:** an operator who picks exactly `#2b3fd0` would keep the blue button. **Cons:** a server field, a response
field and a frame attribute for one edge case, when the frame already carries `data-own-greys` computed from nearly the
same fact. **Rejected**, and listed as an open question in case the founder wants the edge case handled.

### Gold as the focus ring and link colour on Lullaby's pages

**Pros:** matches the landing page. **Cons:** focus would look different on Lullaby's pages and operators' branded
pages; paper gold as a ring needs 3:1 on every ground, which a lighter, more golden value can't reach. **Rejected:**
Decision 3.

### A new JSON output for Rust to read

**Pros:** a typed, stable file for the Rust test. **Cons:** a third output to keep fresh, and the Docker image's Rust
stage doesn't copy it, so the release build would break. **Rejected:** the Rust test already parses `gen-tokens.mjs`
directly and the image already copies it.

### The full variable Fraunces on the hosted pages

**Pros:** optical sizing and every weight available. **Cons:** 118 KB against 17.8 KB; titles are 22–32px at weight 500
and never italic, so the axes buy little. **Rejected** for the hosted pages: it breaks the 60 KB budget on its own.
The console and the account center load it anyway, by the founder's decision 10: optical size then follows the
22–32px titles instead of staying at 36, and `SOFT` is live. Its cost is 118 KB on the first load, then nothing once
Phase 1 caches fonts.

### Fraunces only in the console, the sans on the hosted card

**Pros:** saves about 18 KB on the sign-in path. **Cons:** the hosted heading is the first title most people see.
**Rejected:** Decision 5.

### Hosted fonts through the bundler, preloaded by a Vite plugin

**Pros:** hashed file names. **Cons:** a plugin to maintain, and it would preload on every page, including brands with
their own font. **Rejected:** fixed names work for files that change once a year, and `brand_page::render` already
decides per page.

### Body at 16px

**Pros:** matches the website and today's Manrope x-height. **Cons:** lines run 11% longer, widening every console
column. **Rejected** for the product; the website keeps 16px for prose.

### Keep the website's values in its own CSS and add a lint that compares them

**Pros:** cheaper to build. **Cons:** a lint that compares two copies needs a third list of which values must match,
and that list drifts as the copies did. **Rejected:** one table with two outputs has nothing to compare.

### Share components through a workspace package

**Pros:** one halftone moon. **Cons:** `web/` and `site/` use different build tools and pin React separately; the moon
is the only shared part. **Rejected for now**; revisit if a second shared part appears.

### Restyle after the post-quantum plan removes its screens

**Pros:** no work on Providers, parts of Directory and the passkey options. **Cons:** the console wears two looks for
as long as that plan takes. **Rejected:** Decision 7.

## Non-functional requirements

*   **Performance.** The hosted sign-in page loads at most 60 KB more font than today (about 23 KB measured), and none
    when the brand has its own font. Both faces are preloaded on default-font pages and use `font-display: swap`. The
    console and the account center load the full Fraunces (118 KB) once, then from cache. No new script and no
    request to a third party.
*   **Accessibility.** WCAG 2.2 AA in both themes, per semantic pair. Input borders reach 3:1, including on the hosted
    card (which they don't today). The focus ring is unchanged. Inputs stay 16px; targets at least 24px; rows 44px.
    The moon is `aria-hidden`. `prefers-reduced-motion` is unchanged.
*   **Security.** No new origin: fonts are self-hosted, so the Content Security Policy's `font-src 'self'` is
    unchanged. Custom CSS keeps its layer, selector rules and deny list. The new email heading stack goes through the
    same sanitising as the text stack.
*   **Compatibility.** No public name removed or renamed; `--font-sans` stays one release. Branded deployments change
    only as Goal 10 lists, and the changelog names it.
*   **Maintainability.** One table for every value; two generated outputs checked by `check:design`; Lullaby's Rust
    defaults checked against the table.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| Every unbranded deployment changes look on upgrade, with no opt-out. | Decision 1 accepts it. The changelog's Behaviour section leads with it; the release notes show before and after. An operator who wants a blue primary can set a primary colour of their own (any value but exactly `#2b3fd0`; see the open questions). Rolling back is reverting the release. |
| A branded deployment sees changes it didn't choose (Goal 10's list). | Kept to the list in Goal 10; saved corners keep exact radii; the hosted `elevation` input keeps its meaning; CUJs 2 and 3 are covered by Rust resolver tests and by branded fixtures in the visual run. |
| Regenerating stale stored scales changes a branded deployment's greys slightly. | The generator's one change is the step 8 nudge, which moves step 8 only where it was under 3:1. A brand that set an accent but no tint uses Lullaby's greys, so it also takes the new night steps 6, 7, 10, 11 and 12. A Rust test pins the generator's other steps for a sample of inputs; the visual run covers branded fixtures; the changelog names both. |
| A stored default brand stops matching what it stored. | The resolver regenerates any stored entry whose `generator` is older than the current one. With no colour input, regeneration gives `default_scales()`, the new defaults (CUJ 3); with inputs, it gives the current generator's scales. A Rust resolver test covers both. |
| The web fonts fail to load. | `font-display: swap`; the display stack falls back to book serifs and the text stack to the system sans. |
| A Hindi page shows missing Devanagari glyphs on some system. | The Hindi baselines are read in Phase 6; if any shows missing glyphs (tofu), bundle a Noto Sans Devanagari subset, accepting the bytes on Hindi pages only. |
| Mail clients that force-invert colours lose the button's edge. | A 1px border on the button in its label colour at 40%. |
| Screens restyled now are removed by the post-quantum plan. | Decision 7 accepts the lost work. |
| The Docker image or CI breaks on the new checks. | The website output is skipped when `site/` is absent; the Rust test reads only `gen-tokens.mjs`, which the image already copies. Phase 1 builds the image locally before merge. |
| The design pages describe the new look before a release ships it. | Each changed page carries "Applies from the next release" until the release PR removes it; a tracking issue lists the six phases that must merge before the release. |
| Every visual baseline changes at once, which makes regressions easy to miss. | Each phase regenerates only its own baselines and attaches the diff images; Phase 1's review looks for regressions, not the finished look. |
--------------------------------------------------------------------------------

## Detailed implementation plan

**Before Phase 1:** merge the `site/landing` branch (the website's landing and docs work). Phase 1 writes
`site/app/lx-tokens.css` next to it, and Phase 7 rewrites the CSS it adds.

Each PR does one thing (repo rule), is complete and green on its own, and carries:
- its design pages and the regenerated skill (`node scripts/gen-agent-skill.mjs` from the repository root);
- its changelog lines;
- its regenerated baselines (`node scripts/shots.mjs --visual --check` from `web/`, the diff images read and attached,
  then `--update`).

**Order.** Phase 1, then 2a, then 2b. Phases 3, 4 and 6 need 2b (6 needs only 2a) and go in any order. Phase 5 needs
Phases 3 and 4. Phase 7 needs only Phase 1.

### Gates

Run the gates in the "Phases" column before each PR is opened, one heavy job at a time.

| Gate | Command | Phases |
|---|---|---|
| Rust build, format, lint | `cargo build --workspace --all-targets`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and the same clippy with `-p lullaby-api --features openfga` | 1, 2, 6 |
| Rust tests | `LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 cargo test --workspace -- --test-threads=4` | 1, 2, 6 |
| Image | `docker build .` | 1 |
| Web | `cd web && npm ci && npm run typecheck && npm test && npm run check:design && npm run check:contracts && npm run build` | 1–6 |
| Visual run | `cd web && node scripts/shots.mjs --visual --check` | 1–6 |
| Browser suite | `cd web && npm run e2e` | 1, 2, 5, 6 |
| Contracts | `cd web && UPDATE_CONTRACTS=1 node scripts/export-contracts.mjs`, then the diff read | 1 |
| Website | `cd site && npm ci && npm run build` | 1, 2, 5, 6, 7 (each changes design pages or the site) |

### The pull requests

| PR | Branch | What | Needs |
|---|---|---|---|
| 1 | `design/night-tokens` | Phase 1 | `site/landing` merged |
| 2a | `design/night-kit` | Phase 2a: the kit | 1 |
| 2b | `design/night-shell` | Phase 2b: the shell, the sky panel, the console's Fraunces, the clock | 2a, and `console/sidebar-shell` (PR #6) merged |
| 3a | `design/night-console-menu` | Phase 3, first batch (the old sidebar's Menu group): Dashboard, Users (with User detail and `user-parts/`), Groups, Organizations, Applications, Directory, Analytics; `components/dashboard/` | 2b |
| 3b | `design/night-console-manage` | Phase 3, second batch (the old Manage group, first half): Security, Audit logs, Webhooks, Providers, Secrets, Signing keys, Management keys, Permissions sync, Log streams | 3a |
| 3c | `design/night-console-settings` | Phase 3, third batch (the old Manage group, second half): Email and SMS, Branding, Roles and scopes, Developer scopes, Settings, Impersonation, Global sessions, Security events | 3a |
| 4 | `design/night-account` | Phase 4: the ten Account screens, `_parts/`, `components/org/` | 2b |
| 5a | `design/night-rows-parts` | `RowActions` and `StatusText` with their unit tests; no screen uses them yet | 3a–3c, 4 |
| 5b | `design/night-rows-console` | the console's rows, roles and statuses | 5a |
| 5c | `design/night-rows-account` | the account center's rows and statuses | 5a |
| 5d | `design/night-rows-finish` | `StatusDot` deleted; the pages | 5b, 5c |
| 6 | `design/night-hosted` | Phase 6 | 2a |
| 7 | `site/night-tokens` | Phase 7 | 1 |

A screen file not reached from the sidebar (`Sessions.tsx`, dialogs) goes in the PR of the screen that opens it; each
PR lists its files.

### Phase 1: the table, the faces and the defaults

**Branch** `design/night-tokens`. **Changes** what every surface looks like through the existing parts; no part's
markup changes except the default button.

1. In `web/scripts/gen-tokens.mjs`:
   - change night grey steps 6, 7, 10, 11 and 12;
   - set `surface` and `surface-raised` to paper white and `input-bg` to `var(--lx-surface)`;
   - add the primary, lit and face tokens, each value Rust checks as a one-line string constant;
   - write the `.sf[data-branded][data-own-greys]` primary block (the three primary tokens only);
   - make `ownGreysLight()` write `#ffffff` for `surface` and `surface-raised`;
   - grow the `type` table to `[size, line, tracking, weight]` with the new tracking;
   - change `radius-5`, `radius-6` and `radius-control`, and write the legacy-corner block from `legacyCornerBases`;
   - set `shadow-raised` to the hairline, and `shadow-action` and `shadow-inset` to `none`;
   - point `--primary-fill`, `--primary-fill-pressed` and `--on-primary` at the primary tokens;
   - set `--lx-font-mono` on `.sf` to the system stack;
   - add the `site` group and the second output, `site/app/lx-tokens.css`;
   - make `publicTokens()` skip `--lx-lit`, the three face tokens and the `site` group;
   - make `--check` compare both outputs, skipping the website's when `../site/app` is absent.
2. Run `node scripts/gen-tokens.mjs` from `web/` and commit both outputs.
3. In `web/src/index.css`:
   - remove the Manrope import;
   - add the `@font-face` rules for `Instrument Sans Variable` (the committed Latin file, the package's Latin
     Extended file) and `Fraunces Lullaby`, by hand;
   - import JetBrains Mono;
   - declare `--font-sans`, `--font-display` and `--font-mono` in `@theme inline`;
   - add `.font-display { font-synthesis-weight: none }`;
   - make the `body` rule read `--lx-font-sans`.
4. In `web/src/styles/signin-frame.css`:
   - make the root rule read `--lx-font-sans`;
   - make the soft and outline button styles tint from `--lx-primary` with `--sf-primary-fg` text;
   - declare both `--sf-primary-fg` rules, in `@layer lullaby`;
   - make the input border read `--lx-border-strong`;
   - name the new inputs in the header comment.
5. Add the fonts:
   - commit `web/public/fonts/instrument-sans-latin.woff2` and `web/public/fonts/fraunces-lullaby.woff2`;
   - add `web/scripts/cut-fraunces.py`;
   - in `web/package.json`, remove `@fontsource-variable/manrope` and add `@fontsource-variable/instrument-sans` and
     `@fontsource-variable/jetbrains-mono` 5.3.0; update the lockfile;
   - add both faces to `THIRD_PARTY_LICENSES.md`.
6. Point the `default` variant of `shadcn/button.tsx` at `--lx-primary`, `--lx-primary-hover` and `--lx-on-primary`;
   record it in `UPSTREAM.md`.
7. In `crates/common/src/branding/color.rs`:
   - change the night steps in `default_scales`;
   - add the step 8 nudge to `gray_steps`, with a test over a spread of accents and tints;
   - add a test that pins every other generated step for a sample of inputs;
   - extend `default_scales_match_the_web_token_table` to the night greys and the font stacks;
   - add the measured pairs to the contrast tests.
8. In `crates/common/src/branding.rs`:
   - add `StoredScales.generator` (serde default 0; this release writes 1) and make the resolver regenerate older
     entries;
   - add resolver tests for CUJ 2 (an own-accent row keeps its accent and gets the nudged step 8) and CUJ 3 (a
     logo-only row resolves to the new defaults);
   - add `Font::display_stack()` and change the `Font::Default` and `Font::Custom` stacks.
9. Write the faces on the frame:
   - `frame_vars` (`crates/api/src/brand_page.rs`) and `frameVars` (`web/src/lib/branding.ts`) write `--lx-font-sans`,
     `--lx-font-display` and `--font-sans`;
   - `FONT_STACKS` becomes `{ sans, display }`; `Brand` gains `fontDisplayStack`; `brandEditor.ts` reads it;
   - update `branding.test.ts` and `brandEditor.test.ts`.
10. Replace every Manrope name:
    - the label in `crates/api/src/handlers/branding_admin.rs:231` becomes "Instrument Sans and Fraunces (bundled)";
    - the hint in `Branding.tsx:454` and its test in `Branding.test.tsx`;
    - `web/scripts/mocks/branding.mjs`;
    - `DEFAULT_FONT` in `email.rs` and the test `font_stacks_keep_names_and_gain_system_fallbacks`;
    - `site/content/docs/operations/branding.mdx:91` and `site/content/docs/design/index.mdx:10`.
11. Add the Rust test that writes `web/scripts/mocks/scales.json` when `UPDATE_MOCKS=1` is set and fails when it is
    stale; run it.
12. In `web/scripts/check-design.mjs`, add the face, lit, primary, Tailwind radius name, font byte budget and output
    rules, and update the radius message.
13. Add `web/src/styles/tokens.contrast.test.ts`.
14. In the visual run:
    - add a `check(page)` hook to a state in `web/tests/visual/states.mjs`, run by `shots.mjs` after `document.fonts.ready`;
    - add two branded mocks (a grey tint only; saved `pill` corners) beside the three that exist (each has its own accent);
    - check the primary's fill and the soft and outline text on the unbranded, tint-only and own-accent frames;
    - check the card and input radii on the `pill` frame against today's values.
15. Run `UPDATE_CONTRACTS=1 node scripts/export-contracts.mjs` from `web/` (three tokens added).
16. Update the pages: `colour.mdx`, `type.mdx`, `space-and-radius.mdx`, `elevation-and-motion.mdx`, `branding.mdx`
    (with its alias table), `accessibility.mdx`, each with the release callout. Add the changelog's Behaviour, Added
    and Changed lines.

Also in Phase 1, for the sky panel and the console's font (added with settled decisions 8–12):
- in `gen-tokens.mjs`, add `--lx-site-horizon` (`#142090`) to the site group, write the site group into `tokens.css`
  as well as the website's file, and make `publicTokens()` skip `--lx-site-*`;
- serve `/fonts/*` with `Cache-Control: public, max-age=31536000, immutable` (the static route in `routes.rs`, which
  `security_headers.rs` then leaves alone), name the committed font files with their content hash, and add a route
  test that `/fonts/` answers with that header and another path still gets `no-store`;
- add the site-token rule to `check-design.mjs`, and name the two hosted files in the byte budget.

The review reads the baselines for regressions, not for the finished look: the parts are restyled in Phase 2.

### Phase 2: the kit, then the shell and the sky panel

Two PRs, so each console baseline changes for one reason at a time.

**2a, branch** `design/night-kit`:
1. Restyle the kit in `soft-kit.tsx` and `soft-kit.css`: `Card`, `Tray`, `SoftSection` (with its `footnote`),
   `SoftList`, `SoftListRow`, `SegmentedControl`, `CardHeader`, `EmptyState` (no moon), `Notice`, `Keycap`,
   `TintTag`, `TextAction`. `SoftPageHeader` waits for 2b.
2. Restyle `components/feedback/ErrorMessage.tsx`.
3. Restyle the vendored parts in `shadcn/`: `button.tsx` (outline and secondary), `card.tsx`, `input.tsx`,
   `textarea.tsx`, `select.tsx`, `input-group.tsx`, `table.tsx`, `dropdown-menu.tsx`, `dialog.tsx`, `sheet.tsx`,
   `tooltip.tsx`, `tabs.tsx`; record each in `UPSTREAM.md`.
4. In `index.css`, add the `@layer base` rule for `code` and `pre`, and map `--radius-xl`, `--radius-2xl` and
   `--radius-3xl` to the steps.
5. `Logo.tsx` and the hosted wordmark (`SignInFrame.tsx:180`) in the display face.
6. In `brand_page::render`, add the two preload lines when the page's brand font is `default`.
7. Tests: browser tests that an unbranded sign-in page preloads both files and draws its heading in
   `Fraunces Lullaby`, a custom-font page downloads neither, and `/device` loads no JetBrains Mono; a unit test that
   `EmptyState` draws no moon.
8. Update the pages: `components.mdx`, `patterns.mdx`.

**2b, branch** `design/night-shell`:
1. Add `components/art/HalftoneMoon.tsx`, `lib/moon.ts` and `components/art/SkyPanel.tsx`.
2. Move the bar into `PageFrame`'s `main` (sticky), add the panel and its portal target to `PageFrame`, and render
   `SoftPageHeader` into it, in Fraunces `display`; refuse destructive actions on it in development.
3. Restyle the shell as [The console shell](#the-console-shell) says: the `sidebar-*` colours and `SidebarInset`'s
   ground and edge (recorded in `UPSTREAM.md`), `Sidebar.tsx` (the gold mark, the phase line, the initials disc),
   the sentinel and `data-scrolled`.
4. Commit `web/public/fonts/fraunces-full.<hash>.woff2` and add `styles/shell-fonts.css` (the `:root` override);
   make `frameVars` and `brand_page::frame_vars` always write `--lx-font-display` on the frame.
5. Fix the visual run's clock at `VISUAL_DATE` and count the four mock files' `now` from it; add a visual state with
   the console scrolled past the panel.
6. Tests:
   - `moonPhase` against published new and full moon times (within a day) and its names;
   - `SoftPageHeader` renders into the panel in both layouts (jsdom, with `IntersectionObserver` stubbed);
   - the panel's wrapper has the `dark` class whatever the page's theme;
   - the panel's colour pairs in `tokens.contrast.test.ts`;
   - a browser test that a hosted page never requests the console's Fraunces, and one that the frame's
     `--lx-font-display` wins after the shell has loaded in the same tab.
   `shell/nav.test.tsx` and `shadcn/sidebar.test.tsx` keep passing unchanged.
7. Update the pages: `components.mdx`, `patterns.mdx`, `principles.mdx` (the gradient exception), `surfaces.mdx`.

### Phase 3: console restyle

**Branches** `design/night-console-menu`, `design/night-console-manage`, `design/night-console-settings`.

1. Apply changes 1–4 of "Console and account screens" to each screen of the PR's batch, its parts and the screens
   it opens.
2. Restyle each screen's own pieces in its group's PR: Overview's KPIs (3a), the Branding preview and User detail's
   danger zone (3a and 3c).
3. Replace the group's `rounded-xl`, `rounded-2xl` and `rounded-3xl` with steps, and drop them from the check's
   baseline.

No test that finds an element by role or name changes. If one must, the PR is doing more than a restyle.

### Phase 4: account restyle

**Branch** `design/night-account`.

1. Apply changes 1–4 to `web/src/pages/account/`, `_parts/` and `web/src/components/org/`; keep the settings groups
   as hairline cards.
2. Replace the Tailwind radius names as in Phase 3.

The same rule on tests as Phase 3.

### Phase 5: the row layout

**Branches** `design/night-rows-parts`, `design/night-rows-console`, `design/night-rows-account`,
`design/night-rows-finish`.

**Rows to classify.** The files with icon buttons today, with their count of `size="icon…"` buttons. Each PR marks
every one as a row action (moved into `RowActions` or a `TextAction`) or not (copy, close, reveal: unchanged), and
lists the result in its description.

| PR | Files |
|---|---|
| 5b | `Users.tsx` 5, `Applications.tsx` 5, `RolesAndScopes.tsx` 2, `Providers.tsx` 2, `Groups.tsx` 2, `UserDetail.tsx` 1, `Sessions.tsx` 1, `SecurityEvents.tsx` 1, `ManagementKeys.tsx` 1, `GlobalSessions.tsx` 1, `Branding.tsx` 1, `components/dashboard/shared.tsx` 1, `RolesEditor.tsx` 1, `JwtTemplateDialog.tsx` 1 |
| 5c | `OrgInvitationsTab.tsx` 2, `OrgDevelopersTab.tsx` 2, `MySecurity.tsx` 2, `Credentials.tsx` 2, `ApiKeys.tsx` 2, `orgShared.tsx` 1, `TrustedDevices.tsx` 1, `RecoveryContacts.tsx` 1, `OrgMembersTab.tsx` 1, `OrgAutoJoinTab.tsx` 1, `MySessions.tsx` 1, `MyProfile.tsx` 1, `ConnectedApps.tsx` 1 |
| none | the hosted `OrgSetupSteps.tsx` 2 and `signin-parts.tsx` 1 keep their buttons |

1. **5a.** Add `RowActions` and `StatusText` to `soft-kit.tsx`, with unit tests: each item behind its check; the
   destructive item last; one allowed action draws a `TextAction`; none draws nothing; each `StatusDot` tone maps as
   listed.
2. **5b.** Move the console's row actions into `RowActions`; set roles as text with `isOwnerRole()`; replace the
   console's `StatusDot` calls with `StatusText`. Update the tests that find a per-row button by name to open the
   row's menu first. Add the changelog's Phase 5 Behaviour line.
3. **5c.** The same on the account center; extend the Behaviour line.
4. **5d.** Delete `StatusDot`. Add the row-action and status rules to `patterns.mdx` and `components.mdx`.

### Phase 6: the hosted pages and the emails

**Branch** `design/night-hosted`.

1. Restyle the hosted card's corners and edge in `signin-frame.css`, and `EmailChangeConfirm.tsx`.
2. In `crates/common/src/email.rs`:
   - make `mod neutral` `pub(crate)` and change its four values;
   - change `DEFAULT_BUTTON`, `DEFAULT_ON_BUTTON`, `DEFAULT_BUTTON_DARK`, `DEFAULT_ON_BUTTON_DARK` and
     `Palette::lullaby()`; make `Palette::of` replace the label;
   - add the button border and its colour to the allowed set of
     `every_colour_in_every_mail_is_the_looks_or_a_neutral`;
   - add `heading_font_stack` to `EmailLook`, `Palette` and `from_scales`; set the heading span at 500;
   - extend `hostile_look`, `the_default_look_is_lullabys_own_scales` and the `contains` assertions.
3. Pass `display_stack()` at `crates/api/src/branding_runtime.rs:312` and in the five test calls of `from_scales`.
4. Extend `default_scales_match_the_web_token_table` to the paper white card and the primary pairs against `email.rs`.
5. Add Hindi to the visual run: a `locale` field in `states.mjs`, read by `shots.mjs`; Hindi copies of the sign-in,
   code and password steps. Read the Hindi baselines for missing glyphs.
6. Update `emails.mdx`; add the changelog's Behaviour line for the emails.

### Phase 7: the website on the table

**Branch** `site/night-tokens`.

1. Import `lx-tokens.css` in `site/app/layout.tsx` before `global.css`.
2. Put `lx-night` on the landing's root element (`site/components/landing/landing-page.tsx:30`).
3. Point `landing.module.css` and the other site CSS modules at the table, by the mapping in "The website reads the
   table".
4. In `site/app/global.css`, replace the site's own `--lx-*` declarations and Fumadocs's colours, in `:root`, `.dark`
   and `.dark #nd-sidebar`:

   | Site name today | Reads after |
   |---|---|
   | `--lx-gold`, `--lx-gold-text` | removed; their readers use `--lx-lit` (paper gold deepens from `#a8741c` to `#8a5a12` where `--lx-gold` drew a mark) |
   | `--lx-sidebar` | `--lx-site-sidebar` (`#f6f4ee` / `#090d2b`) |
   | `--lx-code` | `--lx-site-surface` (paper `#f6f3ea`) |
   | `--lx-rule`, `--lx-scrollbar` | `--lx-border-interactive` |
   | `--lx-active` | `--lx-site-active` (`#ecebe3` / gold at 0.07) |
   | `--lx-row-hover` | `--lx-hover` |
   | `--lx-error` | `--lx-danger-fg` |
   | `--lx-selection` | `--lx-site-selection` |
   | `--lx-ease-out` | the table's `--lx-ease-out` (same value; the site's declaration goes) |
   | `--lx-dur-press`, `--lx-dur-base`, `--lx-dur-exit` | `--lx-duration-fast`, `--lx-duration-base`, `--lx-duration-exit` |
   | `--lx-article-pad`, `--lx-fade` | renamed `--site-article-pad`, `--site-fade` (layout, local) |
   | `--color-fd-background` | `--lx-bg` |
   | `--color-fd-foreground`, `-popover-foreground`, `-card-foreground`, `-secondary-foreground`, `-accent-foreground` | `--lx-fg` |
   | `--color-fd-muted`, `--color-fd-secondary` | `--lx-bg-subtle` |
   | `--color-fd-muted-foreground` | `--lx-fg-muted` |
   | `--color-fd-card`, `--color-fd-popover` | `--lx-surface` |
   | `--color-fd-border` | `--lx-border` |
   | `--color-fd-primary` | `--lx-accent-fg` |
   | `--color-fd-primary-foreground` | `--lx-on-solid` |
   | `--color-fd-accent` | `--lx-hover` |
   | `--color-fd-ring` | `--lx-ring` |
   | `--color-fd-overlay` | `--lx-overlay` |
   | `.dark #nd-sidebar` overrides | `--color-fd-background` and `-muted` read `--lx-site-sidebar`; the rest as above |

   The `--lx-site-*` values named here join the table's `site` group in this PR.
5. Add the `check:design` rule that fails a site CSS file declaring an `--lx-*` variable (skipped when `../site` is
   absent).
6. Attach before-and-after screenshots of the landing and three docs pages at 390 and 1440px in both themes.
7. Update `surfaces.mdx`.

## Rollout and rollback

**Rollout.** Phases merge to `main` in the order above. A release is cut only when Phases 1 to 6 have merged, so no
release carries the new defaults on some surfaces and the old look on others. The PR for Phase 1 drafts a tracking
issue that lists the PRs the release waits for, for a maintainer to file. Phase 7 changes only the website and ships
when it merges. The design pages deploy with each merge, so they carry "Applies from the next release" until the
release PR removes it.

**Rollback.** Revert the phase PRs in reverse order, or run the previous release. The new code writes one new field:
brand rows saved after the upgrade store `generator: 1` with the new scales. The previous release ignores the field
and uses those stored scales while their inputs match, so such a brand keeps the nudged step 8 and the new night greys
after a rollback until it is saved again. That is a colour difference within the contrast gate, not a failure; the
rollback note in the changelog says so. Rows saved before the upgrade are never rewritten.

## Testing plan

Each test is tagged with the phase that adds it.

*   **Contrast** (1): the measured pairs in `color.rs`'s contrast tests and in the new
    `web/src/styles/tokens.contrast.test.ts`, both themes.
*   **Defaults agree:** `default_scales_match_the_web_token_table` reads the night greys and the font stacks (1) and the
    paper white card and the primary pairs against `email.rs` (6); `the_default_look_is_lullabys_own_scales` covers each
    `neutral` constant (6).
*   **Generator** (1): grey step 8 reaches 3:1 for a spread of accents and tints; the other steps are unchanged for a
    sample of inputs; `scales.json` is fresh.
*   **Stored scales** (1): Rust resolver tests for CUJ 3 (a logo-only row under the old defaults resolves to the new
    ones) and CUJ 2 (an own-accent row keeps its accent).
*   **Primary and corners** (1): the visual run's checks on the unbranded, tint-only, own-accent and `pill` frames.
*   **Fonts:** the byte budget in `check:design` (1); the browser tests for the heading face, preloads, a custom font and
    `/device` (2).
*   **Lit and art** (2a): `EmptyState` draws no moon. (2b): `moonPhase` against published new and full moons;
    `SoftPageHeader` on the panel in both layouts; the panel is night in paper; its colour pairs; the bar's scrolled
    look in a visual state; a hosted page requests no console font, and the frame's display face wins after the
    shell has loaded.
*   **Checks** (1): `check:design`'s new rules each fail on a sample violation in its own test.
*   **Row actions** (5a, 5b, 5c): `RowActions` and `StatusText` unit tests; each moved action still runs behind its
    check and confirmation in the screen's tests.
*   **Emails** (6): the `contains` assertions for the unbranded and branded looks, both mode blocks, the border and the
    heading stack; `hostile_look` on the new field.
*   **Hindi** (6): the visual run's Hindi baselines, read for missing glyphs.
*   **Visual** (every phase but 7): baselines regenerated from a reviewed diff; axe reports no new serious or critical
    violation.
