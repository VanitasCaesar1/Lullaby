---
name: auth-ui
description: >
  Treato ID web UI. Soft UI on the website tokens, shadcn on Base UI, the soft kit. Sign-in is trust, the console
  is a tool. Use before any UI, layout, styling, or screen work in treato-auth/web.
---

# Auth UI

Treato ID. Two registers on one site. Load global `high-grade-ui` first, then this file, then `web/SOFT_UI.md`
(the rules, the HeroUI -> replacement table, how to check a screen). Founder, 28 Oct 2026: "Follow our soft UI from
other sites." Console motion: none decorative; state change under 250ms. The sign-in frame is the exception below.

## Kit (all under `web/src/`)

- **Tokens:** the website's (`treato-website/app/tokens.css`), generated into `styles/website-tokens.css` with
  `npm run design:sync` (check: `design:sync:check`). Never edit that file. Never a hex, never a second palette.
  Signal Blue `--primary-fill` is the one primary action and the selection; blue as text is `--primary-text`.
  Light and dark both work (`<html data-theme>`, `lib/color-mode.ts`).
- **Controls:** shadcn on `@base-ui/react`, `components/shadcn/` only. Do not run the shadcn CLI.
- **Layout and surfaces:** the soft kit, `components/soft/soft-kit.tsx` (`SoftPage`, `SoftPageHeader`, `SoftSection`,
  `Tray`, `SoftCard`, `SoftList`, `SoftRows`, `SoftField`, `Notice`, `TintTag`, ...). Flat canvas, recessed trays
  holding raised cards, pills for actions. Do not invent a component the kit has.
- **Data parts:** PanelUI `kpi`, `stat`, `rolling-number`, `range-meter` (`components/panelui/`), for the console
  Overview and the like. No other PanelUI primitives.
- **Shell:** `components/shell/AppShell.tsx` (`ConsoleLayout`, `AccountLayout`), sidebar, top bar. Pages render
  `SoftPage` + `SoftPageHeader`; do not rebuild chrome in a page.
- **Sign-in frame:** `components/auth/SignInFrame.tsx` + `styles/signin-frame.css`. Every hosted page (login,
  consent, device, OTP, recovery, link and status pages) sits in it. It is treato-clinic's founder-approved sign-in
  (28 Oct 2026, "this is really good we keep it"): one raised card on the home page's grained sky, a pixel clinic
  across its top (`PixelOpd`), Maya on its edge (`components/maya/`, `lib/signin-maya.ts` picks her pose from the
  step), India in dots behind (`IndiaMap`). Clinic clients (`isClinicClient`: `treato-clinic`,
  `treato-clinic-desktop`) also get `AuthPitch` beside the card from 880px: a greeting for the time of day over a
  clinic's day arriving as notifications. Every other app gets the card centred on the sky with no pitch, and no
  patient copy is invented for it. The page is light whatever the theme: the frame root carries `website-light`
  (generated into `website-tokens.css`, with the `--soft-*` aliases repeated in `soft-kit.css`). No framer-motion:
  motion is CSS and `lib/use-reduced-motion.ts`. Maya's engine, the pixel art and `maya.css` are copied from
  treato-clinic; change them there first. The form inside takes treato-website's `/login` look (56px field shell,
  pill buttons, soft tiles for the other ways in), set in `signin-frame.css`, not in the shared shadcn parts.
- **App name:** show the app's display name, never the client id (`lib/app-name.ts`: static config, else
  `GET /clients/:id/branding`, which answers `name`). "Corporate Directory" (LDAP) shows only for a client whose
  static config in `lib/client-config.ts` has `showLDAP: true`; the server's LDAP switch is not public.
- **Toasts:** `lib/toast.ts` (sonner).
- **PinUI, Rare UI:** not used today (see `web/SOFT_UI.md`). PinUI's licence is unnamed: nothing from PinUI ships
  until its author names one. A Rare UI port needs its copyright header and a credit link. Neither belongs on the
  sign-in surface.
- HeroUI (`@heroui/react`, `@/components/ui`) is still installed only so unmoved pages work. Never add a new
  HeroUI import.

## Registers

- **Login / consent / device / OTP / recovery:** the trust surface, in the clinic's approved frame (the founder
  chose it over the old "calm, no decoration" register: rich and brand-led, never sparse, never a generic left
  panel of a headline and three feature rows, no mismatched halves, light page, Maya is the mascot). Inside the
  card the trust rules still hold: one primary action, no wrap, plain copy that says what to do next, no second
  card. Do not change a handler, a guard, an accessible name or a redirect while restyling.
- **Console and account** (users, apps, sessions, security): a product tool. Rows over cards, short-noun section
  titles, explanations in the footnote, primary actions `h-11`, blocking states as an `error` Notice with the way
  out. Same tokens.

## Bans

- A hex, `bg-white`, `text-gray-*` or `bg-blue-*` in a component; a colour next to a token.
- The display face anywhere; type below 12px; body copy that is not 15px.
- Wrapping the submit/continue primary; a primary at `size="sm"`.
- Landing-page palettes, mesh gradients, glass, gradient text, in the console. (The sign-in frame's sky, frosted
  notes and Maya are the founder-approved exception; its colours are still `color-mix` of the tokens, no hex.)
- A dark sign-in page or a dark form column; a new dependency for motion (no framer-motion).
- Outlines on dark; a page title that is not `SoftPageHeader`.

## Finish

- `cd web && npm run typecheck`, and a build to a temp dir (`npx vite build --outDir /tmp/treato-auth-dist
  --emptyOutDir`; `../static` is tracked build output, do not build into it).
- Look at the screen: `node scripts/shots.mjs --name <you> <routes>` (WebKit headless, mocked API, no backend) at
  1280 and 768, light and dark; read every PNG. See global `finish-gate.md`.
