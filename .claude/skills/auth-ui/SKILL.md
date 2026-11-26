---
name: auth-ui
description: >
  Lullaby web UI (web/): the hosted sign-in pages, account pages and admin console. Neutral tokens that each app's
  branding recolours, shadcn on Base UI, the soft kit. Sign-in is trust, the console is a tool. Load before any UI,
  layout, styling or screen work in web/.
---

# Auth UI

One React app, two registers: the hosted sign-in (trust) and the account pages and console (a tool). Console motion:
none decorative; a state change under 250 ms.

## Kit (all under `web/src/`)

- **Tokens:** `styles/tokens.css` is the only palette. Light on `:root`, dark on `<html data-theme="dark">`
  (`lib/color-mode.ts`); `.light` / `.dark` force one on a subtree. Every brand colour derives from `--primary-fill`.
  The deployment's brand is injected by the server (`#lullaby-brand-data`, `:root` variables); an app's brand goes on
  the sign-in frame itself (`lib/branding.ts`, `frameVars`), so pages must use tokens, never fixed colours. Words a
  brand may change go through `brandText(brand, key, default)`. `--primary-fill` is the one primary action and the
  selection; blue-as-text is `--primary-text`. Font: Manrope (`--font-sans`).
- **Controls:** shadcn on `@base-ui/react`, in `components/shadcn/` only (local changes in its `UPSTREAM.md`). Do not
  run the shadcn CLI.
- **Layout and surfaces:** the soft kit, `components/soft/soft-kit.tsx` (`SoftPage`, `SoftPageHeader`, `SoftSection`,
  `Tray`, `SoftCard`, `SoftList`, `SoftRows`, `SoftField`, `Notice`, `TintTag`, ...). Flat canvas, recessed trays holding
  raised cards, pills for actions. Do not invent a component the kit has.
- **Data parts:** PanelUI `kpi`, `stat`, `rolling-number`, `range-meter` (`components/panelui/`, vendored, MIT, see
  `THIRD_PARTY_LICENSES.md`) for the console overview and the like. No other PanelUI primitives.
- **Shell:** `components/shell/AppShell.tsx` (`ConsoleLayout`, `AccountLayout`), sidebar, top bar, environment badge.
  Pages render `SoftPage` + `SoftPageHeader`; do not rebuild chrome in a page.
- **Sign-in frame:** `components/auth/SignInFrame.tsx` + `styles/signin-frame.css`. Every hosted page (sign-in,
  consent, device, codes, recovery, link and status pages) sits in one card in the brand's layout (centred, split or
  full page): above it the brand's logo (else its icon or the product mark and name), the `login_message`, and below it
  the help, privacy and terms links (docs: `advanced/branding.md`). `size="wide"` for consent and device pages. No mascot, no illustration, no country or
  industry-specific copy.
- **App name:** show the app's display name, never the client id (`lib/branding.ts`, from the injected brand or
  `GET /branding?client_id=`).
- **Toasts:** `lib/toast.ts` (sonner).

## Registers

- **Sign-in, consent, device, codes, recovery:** the trust surface. One primary action, no wrap, plain copy that says
  what to do next, no second card. Do not change a handler, a guard, an accessible name or a redirect while restyling.
- **Account and console** (users, apps, sessions, security): a product tool. Rows over cards, short-noun section titles,
  explanations in the footnote, primary actions `h-11`, blocking states as an `error` `Notice` with the way out.

## Bans

- A hex, `bg-white`, `text-gray-*` or `bg-blue-*` in a component; a colour next to a token.
- Type below 12px; body copy that is not 15px.
- Wrapping the submit/continue primary; a primary at `size="sm"`.
- Landing-page palettes, mesh gradients, glass or gradient text.
- A new dependency for motion (no framer-motion): motion is CSS and `lib/use-reduced-motion.ts`.
- A page title that is not `SoftPageHeader`.

## Finish

- `cd web && npm run typecheck && npm test`, and a build to a temporary directory
  (`npx vite build --outDir /tmp/lullaby-dist --emptyOutDir`): `../static` holds the tracked `index.html`; restore it
  if a build rewrote it.
- Look at the screen: `node scripts/shots.mjs --name <you> <routes>` (WebKit headless, mocked API, no backend) at
  1280 and 768, light and dark; read every PNG.
