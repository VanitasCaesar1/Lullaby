// The screens the visual regression run covers (docs/designs/design-system.md, entry 7): the sign-in steps, three
// awkward sample brands on the frame, the console's list, detail, dialog, sheet, empty state and skeleton, and the
// account center. `node scripts/shots.mjs --visual --check` compares each with its baseline in ./baselines/ and runs
// axe on it; `--update` writes the baselines. Run it on any change to styles/, components/ or branding/.
//
// A state: { name, url, role, locale?: 'hi', steps?(page), api?: { 'GET /path': body | { status, body } }, hold?: ['GET /path'], check?(page) }.
// `api` answers a request differently for this state (an empty list); `hold` never answers one (a skeleton); `check`
// returns the problems found on the loaded page (checks.mjs), which fail the run beside a pixel diff.
import { all, corners, fieldBorder, ownAccent, ownLook } from './checks.mjs'

// Radii at the default `rounded` corners (Lullaby's: a 16px card, 8px fields), and what saved `pill` corners always were
// (24px and 14px times the pill factor 1.17, a field capped at 16px).
const ROUNDED = { card: '16px', field: '8px' }
const PILL = { card: '28.08px', field: '16px' }

const REDIRECT = 'https%3A%2F%2Facme.example%2Fcb'
const oauthFor = (clientId) => `?client_id=${clientId}&redirect_uri=${REDIRECT}&response_type=code&state=s&code_challenge=c&code_challenge_method=S256`

const type = (page, label, value) => page.getByLabel(label, { exact: true }).fill(value)
const press = (page, name) => page.getByRole('button', { name, exact: true }).click()
const settle = (page) => page.waitForTimeout(450)
// The same step in Hindi (`locale: 'hi'` makes the browser and the hosted pages Hindi): the labels are the catalogue's.
const identifyHi = async (page, who) => { await type(page, 'फ़ोन नंबर या ईमेल पता', who); await press(page, 'जारी रखें'); await settle(page) }
const identify = async (page, who) => { await type(page, 'Phone number or email address', who); await press(page, 'Continue'); await settle(page) }

export const states = [
  // The hosted sign-in steps, Lullaby's own brand.
  { name: 'signin-identify', url: '/universal-login', role: 'anon', check: all(ownLook(), corners(ROUNDED), fieldBorder()) },
  { name: 'signin-error', url: '/universal-login', role: 'anon', steps: (p) => identify(p, 'nope') },
  { name: 'signin-code', url: '/universal-login', role: 'anon', steps: (p) => identify(p, '+14155550111') },
  { name: 'signin-password', url: '/universal-login', role: 'anon', steps: (p) => identify(p, 'asha@example.com') },
  // The sign-in, code and password steps in Hindi: Instrument Sans and Fraunces carry Latin only, so the Devanagari comes
  // from the system's own face (read the baselines for missing glyphs).
  { name: 'signin-identify-hi', url: '/universal-login', role: 'anon', locale: 'hi', check: all(corners(ROUNDED), fieldBorder()) },
  { name: 'signin-code-hi', url: '/universal-login', role: 'anon', locale: 'hi', steps: (p) => identifyHi(p, '+14155550111') },
  { name: 'signin-password-hi', url: '/universal-login', role: 'anon', locale: 'hi', steps: (p) => identifyHi(p, 'asha@example.com') },
  { name: 'signin-mfa', url: '/universal-login', role: 'anon', steps: async (p) => { await identify(p, 'asha@example.com'); await type(p, 'Password', 'mfa'); await press(p, 'Sign in'); await settle(p) } },
  { name: 'signin-name', url: '/universal-login', role: 'anon', steps: (p) => identify(p, 'new@example.com') },
  { name: 'signin-sso-confirm', url: '/sign-in/sso-confirm#p=q3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU', role: 'anon' },
  // The link page for a confirmed email change, in the frame (it is signed in: the server only takes the link from the account that asked).
  { name: 'email-change', url: '/email-change?token=tok', role: 'member', api: { 'POST /account/email/change/tok': { message: 'Your sign-in email is now asha@example.com.' } } },
  { name: 'signed-out', url: '/signed-out', role: 'anon' },
  { name: 'consent', url: `/authorize/consent?client_id=acme-web&scope=openid%20profile%20email%20offline_access&redirect_uri=${REDIRECT}`, role: 'member' },
  { name: 'reset-error', url: '/password/reset/tok', role: 'anon', steps: async (p) => { await type(p, 'New password', 'short'); await press(p, 'Reset password'); await settle(p) } },
  // Three awkward brands on the frame: pale yellow, near-black and neon green (scripts/mocks/branding.mjs), each with an
  // accent of its own; then a grey tint only (Lullaby's cream and navy primary on the tint's greys) and saved `pill`
  // corners only (the radii that choice always had).
  { name: 'brand-pale', url: `/universal-login${oauthFor('brand-pale')}`, role: 'anon', check: all(ownAccent(), fieldBorder()) },
  { name: 'brand-ink', url: `/universal-login${oauthFor('brand-ink')}`, role: 'anon' },
  { name: 'brand-neon', url: `/universal-login${oauthFor('brand-neon')}`, role: 'anon', steps: (p) => identify(p, 'nope') },
  { name: 'brand-tint', url: `/universal-login${oauthFor('brand-tint')}`, role: 'anon', check: all(ownLook({ card: true, tintedInk: true }), corners(ROUNDED), fieldBorder()) },
  { name: 'brand-pill', url: `/universal-login${oauthFor('brand-pill')}`, role: 'anon', check: all(ownLook(), corners(PILL), fieldBorder()) },
  // The console.
  { name: 'console-overview', url: '/dashboard', role: 'admin' },
  { name: 'console-list', url: '/dashboard/users', role: 'admin' },
  // Scrolled past the sky panel: the bar has left the panel's colours for the inset's ground and a rule (data-scrolled).
  { name: 'console-scrolled', url: '/dashboard/users', role: 'admin', steps: async (p) => {
    await p.locator('main').evaluate((el) => { el.scrollTop = 320 })
    await p.waitForTimeout(400)
    if (!(await p.locator('[data-slot="shell-bar"][data-scrolled]').count())) throw new Error('the bar did not take its scrolled look')
  } },
  { name: 'console-detail', url: '/dashboard/users/u-cx-1', role: 'admin' },
  { name: 'console-dialog', url: '/dashboard/users', role: 'admin', steps: async (p) => {
    await p.getByRole('button', { name: /^Actions for / }).first().click()
    await p.getByRole('menuitem', { name: 'Delete' }).click()
    await p.waitForTimeout(500)
  } },
  // The Sessions page: its one destructive action is the last section, ruled in the danger colour.
  { name: 'console-sessions', url: '/dashboard/sessions', role: 'admin' },
  { name: 'console-sheet', url: '/dashboard/organizations', role: 'admin', steps: async (p) => { await p.getByText('Northwind Traders', { exact: true }).first().click(); await p.waitForTimeout(900) } },
  { name: 'console-empty', url: '/dashboard/webhooks', role: 'admin', api: { 'GET /admin/webhooks': [] } },
  { name: 'console-skeleton', url: '/dashboard/users', role: 'admin', hold: ['GET /admin/users'] },
  // The sidebar's tabs: the Security tab picked while on a Console page (the strip and the list change, the page does not;
  // on a phone the sidebar is a sheet, opened first), and the quick search with a query.
  { name: 'console-tab-security', url: '/dashboard/users', role: 'admin', steps: async (p) => {
    const tab = p.getByRole('tab', { name: 'Security', exact: true })
    if (!(await tab.isVisible())) { await p.getByRole('button', { name: 'Toggle the sidebar' }).first().click(); await p.waitForTimeout(500) }
    await tab.click()
    await p.waitForTimeout(700)
  } },
  { name: 'console-search', url: '/dashboard/users', role: 'admin', steps: async (p) => {
    const mac = await p.evaluate(() => /Mac/.test(navigator.platform))
    await p.keyboard.press(mac ? 'Meta+k' : 'Control+k')
    await p.getByRole('combobox', { name: 'Search pages' }).fill('se')
    await p.waitForTimeout(600)
  } },
  { name: 'console-branding', url: '/dashboard/branding', role: 'admin' },
  { name: 'console-settings', url: '/dashboard/settings', role: 'admin' },
  // The account center.
  { name: 'account-security', url: '/account/security', role: 'member' },
  { name: 'account-profile', url: '/account/profile', role: 'member' },
  { name: 'account-empty', url: '/account/devices', role: 'member' },
]
