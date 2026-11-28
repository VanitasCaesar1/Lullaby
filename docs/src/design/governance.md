# Governance

How the system changes, who agrees to a change, and the checks that keep code and these pages together.

## Rules

- These pages are the rules. A change to a token, a part or a component's job changes the page in the same commit.
- A change to the public contract (a token or part name, a state or variant value, the deny list, an operator input,
  the contract version) is a design change: write it into a design doc under `docs/designs/` and get the maintainers'
  approval before the code.
- Tokens change in the token table (`web/scripts/gen-tokens.mjs`), then `node scripts/gen-tokens.mjs` from `web/`.
  Never edit `tokens.css` by hand.
- A part, state or variant is renamed or removed only after one major version of deprecation; an old CSS variable
  name stays an alias for one release.
- `npm run check:design` passes with no new baseline entries. Fix a violation; don't add it to the baseline.
- Screenshot baselines change only with a reviewed diff: run `--check`, read the diff images, then `--update`.
- The agent skill is generated: run `node scripts/gen-agent-skill.mjs` from the repository root after changing these
  pages. Never edit `.claude/skills/auth-ui/SKILL.md` by hand.

## Who decides

| Change | Where it is decided | Who approves |
|---|---|---|
| A token's or a part's name, a state or variant value, an operator input, the deny list, the contract version | A design doc in `docs/designs/` (today `design-system.md`) | The maintainers, before the code |
| A token's value within its job, a component's styling, a new use of a component | The pull request, with screenshots | Review |
| The deny list or the custom CSS check | The pull request | Review, and a security review |
| These pages | The pull request | Review |

## Changing a token

1. Edit the table in `web/scripts/gen-tokens.mjs`: `scales`, `semantic`, `aliases`, `space`, `radii`, `dims` or
   `type`.
2. Run `node scripts/gen-tokens.mjs` in `web/`. It writes `src/styles/tokens.css`, including the dark values (once,
   for both the `data-theme` selector and the media query) and the Tailwind theme.
3. If you changed Lullaby's default accent or grey, change `default_scales()` in `crates/common/src/branding/color.rs`
   and the default colours in `crates/common/src/email.rs` to match; tests keep them equal.
4. A new type or radius step also goes into `TYPE_STEPS` or `RADIUS_STEPS` in `web/src/lib/tw.ts`, so `cn` merges it;
   `check:design` fails until it does.
5. Update the page that documents the token, then regenerate the skill.

## Changing a part

- **Adding a part:** add the name to `PARTS` in `crates/common/src/branding/css.rs`, put `data-lx-part` on the
  element, and list it on [Branding contract](./branding.md#part-names).
- **Renaming or removing a part, a state or a variant:** keep the old name accepted for one major version, flag it in
  the console's branding page with its replacement, and note it in `CHANGELOG.md`.
- **Tightening what custom CSS may do:** raise `CONTRACT_VERSION` only for a rule that refuses CSS an earlier contract
  accepted, so stylesheets saved under the old contract keep working with warnings.

## The design check

`npm run check:design` (in `web/`; `node scripts/check-design.mjs`) runs in the image build's web checks. It fails on:

| Rule | Fails on | Use instead |
|---|---|---|
| `type` | a raw `text-[13px]` | the type step (`text-label`) |
| `radius` | a raw `rounded-[24px]` | `rounded-1` … `rounded-6`, `rounded-full`, `rounded-mark` |
| `shadow` | a raw `shadow-[…]` | `shadow-raised`, `shadow-popover`, `shadow-dialog`, `shadow-inset`, `shadow-action` |
| `hex` | a hex colour outside `tokens.css` | a `--lx-*` token |
| `palette` | a Tailwind palette class, `text-white`, `bg-black`, `bg-white`, `text-black` | a `--lx-*` token |
| `old-token` | one of the old variable names | its `--lx-*` name |
| `var` | a `var(--x)` no token file defines | a defined token |
| `style` | an inline `style=` outside the allowlist | a token or a class |
| `tokens` | `tokens.css` not what `gen-tokens.mjs` makes, or `tw.ts` missing a step | `node scripts/gen-tokens.mjs` |
| `copy` | words on a hosted page that skip the catalogues | `tr(key, english)` with the key in `en.ts` and `hi.ts` |
| `skill` | `.claude/skills/auth-ui/SKILL.md` not what the docs make | `node scripts/gen-agent-skill.mjs` |

- **Allowlists** (in the script) exempt a file from a rule, with the reason: `Logo.tsx` from `hex` (the mark's fixed
  colours), the meters and charts from `style`, the frame and the branding preview from `style` (their variables).
- **One value** that must stay can carry `design-allow: <rule> (<why>)` on its line.
- **The baseline** (`scripts/check-design.baseline.json`) lists violations that existed when a rule was added; the
  check fails only when a file has more. It is empty today. `--write-baseline` rewrites it from what is there; use it
  only to remove entries.
- The `skill` rule runs only where `scripts/gen-agent-skill.mjs` exists: not in the image build, whose context leaves
  out the repository's `scripts/`.

## Screenshots

The visual run covers 25 states (`web/tests/visual/states.mjs`): the sign-in steps, the consent, signed-out and
password reset pages, three awkward sample brands (pale yellow, near-black, neon green), the console's overview,
list, detail, dialog, sheet, empty state, skeleton, branding and settings pages, and three account pages. Each is
taken at 1280 and 390 wide, light and dark, in headless WebKit against the mocked API (no backend): 100 baselines in
`web/tests/visual/baselines/`.

```bash
cd web
# WebKit for Playwright; set the path when it isn't in Playwright's default cache.
export PLAYWRIGHT_BROWSERS_PATH=/path/to/ms-playwright   # the folder holding webkit-*
node scripts/shots.mjs --visual --check                  # compare every state, run axe
node scripts/shots.mjs --visual --check --only console-  # just the states whose name contains this
node scripts/shots.mjs --visual --update                 # write the baselines
```

`--check` fails when a state differs from its baseline in more than 0.3% of its pixels (a pixel differs when a
channel moves by more than 16), or on a serious or critical axe violation not in `web/tests/visual/axe-known.json`. The
new shots and red diff images go to `/tmp/visual-shots/`.

Run it on any change to `web/src/styles/`, `web/src/components/` or branding, and before a release. To update the
screenshots:

1. Run `--check` and open every diff image it names.
2. When every difference is intended, run `--update`. A full update also rewrites `axe-known.json` from what axe saw;
   `--only` leaves it alone.
3. Commit the baselines with the change, and say in the commit what changed on screen.

The pictures in these pages are copies of baselines, downscaled to at most 960 pixels wide and 150 KB, in
`docs/src/design/images/`. Copy them again when the screens they show change.

For a look at any route outside the visual run: `node scripts/shots.mjs --name <you> <routes>` writes to
`/tmp/<you>-shots/`.

## The agent skill

`.claude/skills/auth-ui/SKILL.md` is what coding agents read before UI work. `scripts/gen-agent-skill.mjs` writes it
from these pages: the **Rules** section of each page, in the order of the book's contents, with a link to the full
page. So a rule belongs in a page's **Rules** section to reach the skill.

```bash
node scripts/gen-agent-skill.mjs           # write the skill
node scripts/gen-agent-skill.mjs --check   # exit 1 when it is stale (check:design runs this)
```

## The book

`mdbook build docs` builds these pages. The Rust test `crates/api/src/docs_tests.rs` checks that `SUMMARY.md` lists
every page and that every relative link resolves.
