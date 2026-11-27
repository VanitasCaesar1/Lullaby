# Design system

Every page Lullaby serves has two owners. Lullaby decides its structure, behaviour and safety; the operator decides how
it looks, within limits Lullaby sets. So the design system is two things:

- **The rules Lullaby's own surfaces follow:** the hosted sign-in pages, the account center, the admin console and the
  emails. They look like one product, in Lullaby's soft look: Manrope, pill-shaped controls, rounded trays, generous
  spacing and quiet colour.
- **The contract an operator brands against:** a few inputs (accent colour, grey tint, page colours, corners, density,
  font, logos, layout) from which Lullaby derives every colour, radius and size. A brand can change how a page looks;
  it can't break its contrast, hide its security text or rearrange its parts.

These pages are the rules. The code follows them, `npm run check:design` enforces what a script can check, and the
agent skill (`.claude/skills/auth-ui/SKILL.md`) is generated from them.

![The hosted sign-in page in Lullaby's own look, light](./images/signin-identify-1280-light.png)

## Rules

- These pages are the rules. When code and a page disagree, fix the code, or change the page in the same change
  ([Governance](./governance.md)).
- Components read the semantic tokens (`--lx-*`, Layer 2) only: no hex colour, no raw `text-[Npx]`, `rounded-[…]` or
  `shadow-[…]`, no Tailwind palette class (`bg-blue-500`, `text-white`).
- Build from the soft kit (`web/src/components/soft/soft-kit.tsx`) and the vendored shadcn parts
  (`web/src/components/shadcn/`). Don't write a component the kit already has. Don't run the shadcn CLI; local changes
  to a vendored part are listed in its `UPSTREAM.md`.
- Restyling never changes a handler, a guard, an accessible name or a redirect.
- Before calling UI work done: `cd web && npm run typecheck && npm test && npm run check:design`, then the visual run
  (`node scripts/shots.mjs --visual --check`) when `styles/`, `components/` or branding changed.

## The pages

| Page | What it decides |
|---|---|
| [Principles](./principles.md) | What the system is for, and the two registers: trust and tool |
| [Surfaces](./surfaces.md) | What a brand may change on each surface |
| [Colour](./colour.md) | Scales, step jobs, semantic tokens, generation and the contrast gate |
| [Type](./type.md) | The type scale, weights and fonts |
| [Space and radius](./space-and-radius.md) | The space scale, density and the radius factor |
| [Elevation and motion](./elevation-and-motion.md) | Shadows, surfaces in dark mode, durations and easings |
| [Components](./components.md) | One component per job: anatomy, states and tokens |
| [Patterns](./patterns.md) | Sign-in steps, forms, loading, empty states, destructive actions, tables, page headers |
| [Content and voice](./content.md) | Glossary, message shapes and the catalogues |
| [Branding contract](./branding.md) | Inputs, derivation, layering, part names, custom CSS rules, deprecation |
| [Emails](./emails.md) | The email layout and the part of the brand it uses |
| [Accessibility](./accessibility.md) | WCAG 2.2 AA: focus, targets, inputs, motion, errors, the axe pass |
| [Governance](./governance.md) | How a token or part changes, the checks, and screenshots |

For the operator's step-by-step guide to branding, see [Branding your sign-in](../advanced/branding.md).

## Where it lives

| What | Where |
|---|---|
| The token table | `web/scripts/gen-tokens.mjs`, which writes `web/src/styles/tokens.css` |
| Tokens to Tailwind, focus, motion, overlays | `web/src/index.css` |
| The hosted frame | `web/src/components/auth/SignInFrame.tsx`, `web/src/styles/signin-frame.css` |
| The soft kit | `web/src/components/soft/soft-kit.tsx`, `web/src/styles/soft-kit.css` |
| Errors and confirmations | `web/src/components/feedback/ErrorMessage.tsx`, `web/src/components/dashboard/shared.tsx` |
| Vendored primitives | `web/src/components/shadcn/` |
| Brand inputs, layering, the gate | `crates/common/src/branding.rs` |
| Scale generation, contrast | `crates/common/src/branding/color.rs` |
| Part names, the custom CSS check | `crates/common/src/branding/css.rs` |
| The brand on the page | `crates/api/src/brand_page.rs` (`frame_vars`), `web/src/lib/branding.ts` (`frameVars`) |
| Emails | `crates/common/src/email.rs` |
| Checks | `web/scripts/check-design.mjs`, `web/scripts/shots.mjs`, `web/tests/visual/` |
| The agent skill | `.claude/skills/auth-ui/SKILL.md`, written by `scripts/gen-agent-skill.mjs` |
