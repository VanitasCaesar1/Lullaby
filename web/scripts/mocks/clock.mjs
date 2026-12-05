// The date every screenshot harness lives on (docs/designs/night-design-system.md, "The sky panel", Stable screenshots).
// The panel's moon and the sidebar's phase line read the page's clock, and the mocks count their timestamps from it, so a
// baseline is the same on any day. It is before setup.mjs's `expires_at` (2026-11-08). The harnesses set the page's
// clock to it with Playwright's `clock.setFixedTime`.
export const VISUAL_DATE = '2026-11-02T21:00:00Z'
export const VISUAL_NOW = Date.parse(VISUAL_DATE)
