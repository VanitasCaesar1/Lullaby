/* eslint-disable no-console */
// Walks the hosted sign-in pages through their states and shoots each one (WebKit headless, mocked API).
// shots.mjs only loads a route; the code step, the password step or an error needs typing, so this script
// drives the page. Same server, same mocks (scripts/mocks/signin.mjs, with the request body this time).
//
//   node scripts/signin-shots.mjs --name signin [--only <slug-substring>] [--widths 1280,768] [--schemes light,dark]
import { mkdir } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { webkit } from '@playwright/test'
import { createServer } from 'vite'
import { answer } from './mocks/index.mjs'
import { signinRoutes } from './mocks/signin.mjs'
import { MEMBER_TOKEN } from './mocks/fixtures.mjs'
import { createSession } from './mocks/session.mjs'
import { VISUAL_DATE } from './mocks/clock.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const args = process.argv.slice(2)
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d)
const name = opt('--name', 'signin')
const only = opt('--only', '')
const widths = opt('--widths', '1280,936,768,390').split(',').map(Number)
const schemes = opt('--schemes', 'light,dark').split(',')
const out = `/tmp/${name}-shots`

const REDIRECT = 'https%3A%2F%2Facme.example%2Fcb'
const oauthFor = (clientId) => `?client_id=${clientId}&redirect_uri=${REDIRECT}&response_type=code&state=s&code_challenge=c&code_challenge_method=S256`
const OAUTH = oauthFor('acme-web')

const typeInto = (page, label, value) => page.getByLabel(label, { exact: true }).fill(value)
const press = (page, name) => page.getByRole('button', { name, exact: true }).click()
const settle = (page) => page.waitForTimeout(450)

/** [slug, url, role, steps(page)] */
const scenarios = [
  // Two clients (mocks/signin.mjs, GET /clients/:id/branding): acme-web with Lullaby's default brand, brand-demo with
  // its own primary colour and a login message. Each: the start, a typed number, the code step, an error and the consent page.
  ...[['default', 'acme-web'], ['brand', 'brand-demo']].flatMap(([tag, id]) => [
    [`${tag}-start`, `/universal-login${oauthFor(id)}`, 'anon', async () => {}],
    [`${tag}-phone`, `/universal-login${oauthFor(id)}`, 'anon', async (p) => { await typeInto(p, 'Phone number or email address', '+1 415 555 01'); await settle(p) }],
    [`${tag}-otp`, `/universal-login${oauthFor(id)}`, 'anon', async (p) => { await typeInto(p, 'Phone number or email address', '+14155550111'); await press(p, 'Continue'); await settle(p) }],
    [`${tag}-error`, `/universal-login${oauthFor(id)}`, 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'nope'); await press(p, 'Continue'); await settle(p) }],
    [`${tag}-consent`, `/authorize/consent?client_id=${id}&scope=openid%20profile%20email&redirect_uri=${REDIRECT}`, 'member', async () => {}],
  ]),
  ['login-identify', '/universal-login', 'anon', async () => {}],
  ['login-identify-oauth', `/universal-login${OAUTH}`, 'anon', async () => {}],
  ['login-identify-error', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'nope'); await press(p, 'Continue'); await settle(p) }],
  // A typo in the address: offered as a one-tap fix, never changed on its own (lib/identifier-hint.ts).
  ['login-typo-comma', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'chakravarthi@borrro,com'); await press(p, 'Continue'); await settle(p) }],
  ['login-typo-domain', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@gmial.com'); await p.waitForTimeout(900) }],
  ['login-otp', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', '+14155550111'); await press(p, 'Continue'); await settle(p) }],
  ['login-otp-filled', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', '+14155550111'); await press(p, 'Continue'); await settle(p); await p.getByLabel('6-digit verification code').pressSequentially('48'); await settle(p) }],
  ['login-otp-error', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', '+14155550111'); await press(p, 'Continue'); await settle(p); await p.getByLabel('6-digit verification code').fill('000000'); await settle(p) }],
  ['login-password', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p) }],
  ['login-password-error', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'wrong'); await press(p, 'Sign in'); await settle(p) }],
  ['login-password-locked', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'locked'); await press(p, 'Sign in'); await settle(p) }],
  ['login-mfa', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'mfa'); await press(p, 'Sign in'); await settle(p) }],
  ['login-mfa-error', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'mfa'); await press(p, 'Sign in'); await settle(p); await p.getByLabel('6-digit verification code').fill('000000'); await settle(p) }],
  ['login-backup', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'mfa'); await press(p, 'Sign in'); await settle(p); await press(p, 'Use backup code'); await settle(p) }],
  ['login-enroll-totp', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'enroll'); await press(p, 'Sign in'); await settle(p); await press(p, 'Authenticator app'); await p.waitForTimeout(2500) }],
  ['login-enroll-backup', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Password', 'enroll'); await press(p, 'Sign in'); await settle(p); await press(p, 'Authenticator app'); await p.waitForTimeout(2500); await p.getByLabel('6-digit verification code').fill('123456'); await p.waitForTimeout(1500) }],
  // The whole cookie-session journey: the code signs in, the page trades the tokens for the session cookie (POST /web/session),
  // then loads the account pages, which ask /profile with that cookie and no token anywhere in localStorage.
  ['login-signed-in', '/universal-login', 'anon', async (p) => {
    await typeInto(p, 'Phone number or email address', '+14155550111'); await press(p, 'Continue'); await settle(p)
    await p.getByLabel('6-digit verification code').fill('111111')
    await p.waitForURL(/\/account/, { timeout: 8000 })
    await p.waitForLoadState('networkidle').catch(() => undefined)
    await settle(p)
    const stored = await p.evaluate(() => Object.keys(localStorage).filter((k) => /token/i.test(k)))
    if (stored.length) throw new Error(`localStorage holds ${stored.join(', ')}`)
  }],
  ['login-register', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'new@example.com'); await press(p, 'Continue'); await settle(p) }],
  ['login-sso', `/universal-login${OAUTH}`, 'anon', async (p) => { await press(p, 'Sign in with SSO'); await settle(p) }],
  ['login-ldap', `/universal-login${OAUTH}`, 'anon', async (p) => { await press(p, 'Corporate Directory'); await settle(p) }],
  ['login-terms', `/universal-login${OAUTH}`, 'anon', async (p) => { await typeInto(p, 'Phone number or email address', '+14155550111'); await press(p, 'Continue'); await settle(p); await p.getByLabel('6-digit verification code').fill('111111'); await p.waitForTimeout(1500) }],
  // Sign-up is code first: the create-account form, then the code step for the new address.
  ['register-code', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'new@example.com'); await press(p, 'Continue'); await settle(p); await typeInto(p, 'Full name (optional)', 'Sofia Lindqvist'); await typeInto(p, 'New password', 'harbour-42-River'); await typeInto(p, 'Confirm password', 'harbour-42-River'); await press(p, 'Create account'); await settle(p) }],
  ['consent', `/authorize/consent?client_id=acme-web&scope=openid%20profile%20email%20offline_access%20org%3Amembers%3Aread&redirect_uri=${REDIRECT}`, 'member', async () => {}],
  ['consent-missing', '/authorize/consent', 'member', async () => {}],
  ['device', '/device', 'member', async () => {}],
  ['device-filled', '/device?code=KQWD-7M2X', 'member', async () => {}],
  ['device-consent', '/device', 'member', async (p) => { await typeInto(p, 'Device code', 'kqwd7m2x'); await press(p, 'Continue'); await settle(p) }],
  ['device-bad', '/device', 'member', async (p) => { await typeInto(p, 'Device code', 'BAD00000'); await press(p, 'Continue'); await settle(p) }],
  ['device-done', '/device', 'member', async (p) => { await typeInto(p, 'Device code', 'kqwd7m2x'); await press(p, 'Continue'); await settle(p); await press(p, 'Allow'); await settle(p) }],
  ['invite-joined', '/invite/ok', 'member', async () => {}],
  ['invite-bad', '/invite/bad', 'member', async () => {}],
  ['magic-error', '/magic/tok', 'anon', async () => {}],
  // An organization sign-in coming back (design §A.1, §A.11): a refusal, the portal-started "Continue as", the
  // refused handoff, and the first-link proof with each of its three ways.
  ['sso-error', '/sign-in/sso#e=sso_busy', 'anon', async () => {}],
  ['sso-continue', '/sign-in/sso#h=idpq3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU', 'anon', async (p) => { await settle(p) }],
  ['sso-continue-other', '/sign-in/sso#h=idpotherq3Zx8n2Lr0VbYw7TcHk5mDa9sFg', 'anon', async (p) => { await settle(p) }],
  ['sso-gone', '/sign-in/sso#h=goneq3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6', 'anon', async (p) => { await settle(p) }],
  ['sso-confirm', '/sign-in/sso-confirm#p=q3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU', 'anon', async () => {}],
  ['sso-confirm-totp', '/sign-in/sso-confirm#p=q3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU', 'anon', async (p) => { await press(p, 'Use my authenticator app'); await settle(p) }],
  ['sso-confirm-email', '/sign-in/sso-confirm#p=q3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU', 'anon', async (p) => { await press(p, 'Email me a code'); await settle(p) }],
  ['sso-confirm-wrong', '/sign-in/sso-confirm#p=q3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU', 'anon', async (p) => { await press(p, 'Use my authenticator app'); await settle(p); await p.getByLabel('6-digit verification code').fill('000000'); await press(p, 'Confirm'); await settle(p) }],
  ['sso-confirm-expired', '/sign-in/sso-confirm', 'anon', async () => {}],
  ['login-sso-choice', '/universal-login', 'anon', async (p) => { await typeInto(p, 'Phone number or email address', 'asha@corp.example'); await press(p, 'Continue'); await settle(p) }],
  ['verify-email-ok', '/verify-email?token=good', 'anon', async () => {}],
  ['verify-email-bad', '/verify-email?token=bad', 'anon', async () => {}],
  ['reset-request', '/password/reset', 'anon', async () => {}],
  ['reset-sent', '/password/reset', 'anon', async (p) => { await typeInto(p, 'Email address', 'asha@example.com'); await press(p, 'Send link'); await settle(p) }],
  ['reset-new', '/password/reset/tok', 'anon', async () => {}],
  ['reset-new-error', '/password/reset/tok', 'anon', async (p) => { await typeInto(p, 'New password', 'short'); await press(p, 'Reset password'); await settle(p) }],
  ['reset-phone', '/reset-password', 'anon', async () => {}],
  ['reset-phone-otp', '/reset-password', 'anon', async (p) => { await typeInto(p, 'Phone number', '+14155550111'); await press(p, 'Send code'); await settle(p) }],
  ['recover', '/recover', 'anon', async () => {}],
  ['recover-choose', '/recover', 'anon', async (p) => { await typeInto(p, 'Phone number or email', 'asha@example.com'); await press(p, 'Continue'); await settle(p) }],
  ['recover-code', '/recover', 'anon', async (p) => { await typeInto(p, 'Phone number or email', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await p.getByRole('button', { name: /Email a code to me/ }).click(); await settle(p) }],
  ['recover-code-error', '/recover', 'anon', async (p) => { await typeInto(p, 'Phone number or email', 'asha@example.com'); await press(p, 'Continue'); await settle(p); await p.getByRole('button', { name: /Email a code to me/ }).click(); await settle(p); await p.getByLabel('6-digit verification code').fill('000000'); await press(p, 'Continue'); await settle(p) }],
]

const freePort = () => new Promise((res, rej) => { const s = net.createServer(); s.once('error', rej); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => res(port)) }) })

let server
let browser
const problems = []
const unmocked = new Set()
try {
  const port = await freePort()
  server = await createServer({ root: webRoot, logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true, hmr: false } })
  await server.listen()
  const origin = `http://127.0.0.1:${port}`
  await mkdir(out, { recursive: true })
  browser = await webkit.launch({ headless: true })
  const written = []
  const chosen = scenarios.filter(([slug]) => !only || slug.includes(only))
  for (const scheme of schemes) {
    for (const width of widths) {
      for (const [slug, url, role, steps] of chosen) {
        const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: scheme, deviceScaleFactor: 1, locale: 'en-US' })
        const session = createSession(role === 'member' ? MEMBER_TOKEN : '')
        await context.clock.setFixedTime(VISUAL_DATE) // the moon and the mocks' timestamps: one fixed night (mocks/clock.mjs)
        await context.route('**/*', async (route) => {
          const req = route.request()
          const u = new URL(req.url())
          if (u.origin !== origin) return route.abort()
          const type = req.resourceType()
          if (type === 'document') {
            const html = await (await fetch(`${origin}/index.html`)).text()
            return route.fulfill({ status: 200, contentType: 'text/html', body: await server.transformIndexHtml(u.pathname, html) })
          }
          if (type === 'fetch' || type === 'xhr') {
            const token = session.tokenOf(req.headers())
            let body
            try { body = req.postDataJSON() } catch { body = undefined }
            let res = session.handle(req.method(), u.pathname, body)
            if (!res) for (const [m, pattern, handler] of signinRoutes) {
              if (m !== req.method()) continue
              const match = u.pathname.match(pattern)
              if (match) { res = handler(match, { token, body, search: u.search }); break }
            }
            res ??= answer(req.method(), u.pathname, token, u.search)
            if (!res) {
              unmocked.add(`${req.method()} ${u.pathname}`)
              return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'not mocked' }) })
            }
            return route.fulfill({ status: res.status, contentType: 'application/json', body: res.body === undefined ? undefined : JSON.stringify(res.body) })
          }
          return route.continue()
        })
        const page = await context.newPage()
        const label = `${slug} [${width} ${scheme}]`
        page.on('pageerror', (e) => problems.push(`${label} pageerror: ${e.message}`))
        page.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push(`${label} console: ${m.text().slice(0, 200)}`) })
        try {
          await page.goto(origin + url, { waitUntil: 'load' })
          await page.waitForLoadState('networkidle').catch(() => undefined)
          await page.evaluate(() => document.fonts.ready)
          await page.waitForTimeout(400)
          await steps(page)
          await page.waitForTimeout(300)
          const h = await page.evaluate(() => document.documentElement.scrollHeight)
          if (h > 900) await page.setViewportSize({ width, height: Math.min(h, 3000) })
          await page.waitForTimeout(150)
          const file = path.join(out, `${slug}-${width}-${scheme}.png`)
          await page.screenshot({ path: file })
          written.push(file)
        } catch (err) {
          problems.push(`${label} failed: ${String(err.message).split('\n')[0]}`)
        }
        await context.close()
      }
    }
  }
  console.log(`${written.length} screenshots in ${out}`)
  if (unmocked.size) console.log(`Unmocked:\n${[...unmocked].map((u) => `  ${u}`).join('\n')}`)
  if (problems.length) console.log(`Problems:\n${[...new Set(problems)].map((p) => `  ${p}`).join('\n')}`)
} catch (err) {
  console.error(err)
  process.exitCode = 1
} finally {
  await browser?.close().catch(() => undefined)
  await server?.close().catch(() => undefined)
  process.exit(process.exitCode ?? 0)
}
