---
name: auth-ui
description: >
  Treato ID web UI. HeroUI v3, royal accent, login is trust, dashboard is a tool.
  Use before any UI, layout, styling, or screen work in treato-auth/web.
---

# Auth UI

Treato ID. Two registers on one site. Load global `high-grade-ui` first, then this file. Motion: skip decorative on login; state change under 250ms.

## Kit

- HeroUI v3 via `web/src/components/ui/index.tsx`. Do not invent a third button.
- Tokens in `web/src/index.css`: royal `#0071E3`, radius `0.75rem`, Inter body.
- Clash Display on the brand lockup only — never on form labels, tables, or dashboard chrome.

## Registers

- **Login / consent / OTP / recovery:** calm, Apple-like trust. Forms are product density. One primary, no wrap.
- **ID dashboard** (users, apps, sessions): product tool. Linear density. Same tokens.

## Bans

- Display font on anything but the lockup.
- Hardcoded colors next to CSS tokens.
- Wrapping the submit/continue primary.
- Landing-page palettes.

## Finish

Browser at ~768 and ~1280 on login and on the dashboard surface you changed. See global `finish-gate.md`.
