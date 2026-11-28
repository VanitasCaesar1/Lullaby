/**
 * The browser suite (docs/designs/flows-and-contracts.md §5). Run it from `web/` with `npm run e2e`.
 *
 * Projects (the matrix, §5.3):
 *   E2E_MATRIX=pr     chromium-desktop and webkit-phone (a pull request)
 *   E2E_MATRIX=full   all six (main, and the gate for a release)
 *   unset             webkit-desktop (a Mac without Chrome; the full matrix runs in CI)
 * `--project <name>` still narrows any of them.
 */
import { defineConfig, devices } from '@playwright/test'
import { MAIN_ORIGIN } from './env'

const projects = {
  'chromium-desktop': { ...devices['Desktop Chrome'] },
  'chromium-phone': { ...devices['Pixel 7'] },
  'firefox-desktop': { ...devices['Desktop Firefox'] },
  // Firefox has no `isMobile`: the phone project is the desktop browser at a phone's viewport.
  'firefox-phone': { ...devices['Desktop Firefox'], viewport: { width: 390, height: 844 } },
  'webkit-desktop': { ...devices['Desktop Safari'] },
  'webkit-phone': { ...devices['iPhone 14'] },
} as const

const matrix = process.env.E2E_MATRIX ?? 'local'
const selected: (keyof typeof projects)[] =
  matrix === 'full'
    ? (Object.keys(projects) as (keyof typeof projects)[])
    : matrix === 'pr'
      ? ['chromium-desktop', 'webkit-phone']
      : ['webkit-desktop']

export default defineConfig({
  testDir: './flows',
  outputDir: './test-results',
  globalSetup: './global-setup.ts',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  // Retries run on main only (E2E_RETRIES=1 in that job). A person marks a flaky test `test.fixme` with an issue link;
  // nothing is quarantined automatically.
  retries: Number(process.env.E2E_RETRIES ?? 0),
  workers: Number(process.env.E2E_WORKERS ?? (process.env.CI ? 2 : 2)),
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI
    ? [['list'], ['github'], ['./reporters/flaky-summary.ts']]
    : [['list']],
  use: {
    baseURL: MAIN_ORIGIN,
    // English, so accessible names are stable.
    locale: 'en-US',
    timezoneId: 'UTC',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
  },
  projects: selected.map((name) => ({ name, use: projects[name] })),
})
