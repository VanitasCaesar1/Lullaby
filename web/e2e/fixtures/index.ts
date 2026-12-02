/**
 * The suite's `test`: one identity, one rate-limit bucket and one OAuth request per test.
 *
 *  - `ip`: a test-only client address sent as `X-Real-IP` on every request of the context. `client_ip.rs` honours it
 *    from loopback, so each test has its own rate-limit bucket and parallel tests never share limits.
 *  - `identity`: `<test-id>+e2e@example.test`. The `[test_mode]` pattern gives it the fixed email code for sign-in
 *    and sign-up; every other message (recovery codes, step-up codes, magic links, SMS codes) goes to the capture
 *    server, read through `mailbox`.
 *  - `app`: the OAuth client under test. Its redirect target is answered by the fixture, so a sign-in that ends
 *    properly lands on `http://127.0.0.1:9/callback?code=...&state=...`, which the test reads.
 */
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test as base, expect, type Page } from '@playwright/test'
import { Mailbox } from '../capture'
import { CLIENT_ID, CLIENT_REDIRECT, MAIN_ORIGIN, STATE_FILE, TEST_DOMAIN, type E2eState } from '../env'
import { call, enrolTotp, passwordLogin, PASSWORD, signUp, type Tokens } from './api'
import type { Authenticator } from './totp'

export { expect, PASSWORD }

export interface Account {
  email: string
  password: string
  tokens: Tokens
  authenticator?: Authenticator
  backupCodes?: string[]
}

export interface OAuthRequest {
  /** `/authorize?...` for this request. */
  url: string
  state: string
  nonce: string
  verifier: string
  params: URLSearchParams
}

export interface AppReturn { code: string | null; error: string | null; state: string | null; url: URL }

export interface App {
  clientId: string
  /** A fresh PKCE request for this client; `extra` adds parameters (`login_hint`, `screen_hint`, `prompt`, ...). */
  request(extra?: Record<string, string>, clientId?: string): OAuthRequest
  /** Waits for the browser to reach the app's callback (served by the setup) and returns what it received. */
  returned(page: Page, req: OAuthRequest): Promise<AppReturn>
  /** Spends the code at `/token` with the request's verifier: the access token of a completed sign-in. */
  exchange(req: OAuthRequest, code: string, clientId?: string): Promise<{ access_token: string; id_token?: string }>
}

export interface Fixtures {
  ip: string
  identity: string
  mailbox: Mailbox
  state: E2eState
  app: App
  macWebkitSessionCookie: void
  /** Another test-only identity of the same test. */
  another(label: string): string
  /** A plain account (email, password) made through the sign-up routes. */
  account(opts?: { email?: string; totp?: boolean; password?: string }): Promise<Account>
}

/** A client address no other test uses (the 10.0.0.0/8 block). */
function freshIp(): string {
  const r = randomBytes(3)
  return `10.${r[0]}.${r[1]}.${r[2] || 1}`
}

const b64url = (b: Buffer) => b.toString('base64url')

function idFor(title: string): string {
  const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 24)
  return `${slug}-${randomBytes(3).toString('hex')}`
}

export const test = base.extend<Fixtures>({
  ip: async ({}, use) => {
    await use(freshIp())
  },
  // Every request of the context carries the test's address; a plain fixture overrides the option.
  extraHTTPHeaders: async ({ ip }, use) => {
    await use({ 'x-real-ip': ip })
  },
  identity: async ({}, use, testInfo) => {
    await use(`${idFor(testInfo.title)}+e2e@${TEST_DOMAIN}`)
  },
  mailbox: async ({}, use) => {
    await use(new Mailbox())
  },
  state: async ({}, use) => {
    await use(JSON.parse(readFileSync(STATE_FILE, 'utf8')) as E2eState)
  },
  another: async ({}, use, testInfo) => {
    const base = idFor(testInfo.title)
    await use((label: string) => `${base}-${label}+e2e@${TEST_DOMAIN}`)
  },
  account: async ({ ip, identity }, use) => {
    await use(async (opts = {}) => {
      const email = opts.email ?? identity
      const password = opts.password ?? PASSWORD
      // Each account is made from its own address: sign-up has a tight limit per client address.
      const own = freshIp()
      const tokens = await signUp(email, { password, ip: own })
      const account: Account = { email, password, tokens }
      if (opts.totp) Object.assign(account, await enrolTotp(tokens.access_token, own))
      return account
    })
  },
  // Apple's WebKit (a Mac) refuses a `Secure` cookie over http, even on localhost, and the browser session cookie is
  // `__Host-` and always `Secure`. Chromium, Firefox and Linux WebKit accept it. On a Mac, the answer of `/web/session`
  // is passed on as it is and the cookie it sets (or clears) is also put in the context by hand, so account pages and
  // invitations can be driven locally. Nothing changes anywhere else.
  macWebkitSessionCookie: [async ({ context, browserName }, use) => {
    if (browserName === 'webkit' && process.platform === 'darwin') {
      await context.route('**/web/session', async (route) => {
        const res = await route.fetch()
        for (const h of res.headersArray().filter((x) => x.name.toLowerCase() === 'set-cookie')) {
          const [pair, ...attrs] = h.value.split(';').map((x) => x.trim())
          const [name, ...v] = pair.split('=')
          if (!name.startsWith('__Host-')) continue
          const gone = v.join('=') === '' || attrs.some((a) => /^max-age=0$/i.test(a))
          if (gone) await context.clearCookies({ name })
          else await context.addCookies([{ name, value: v.join('='), url: MAIN_ORIGIN, secure: true, httpOnly: true, sameSite: 'Strict' }])
        }
        await route.fulfill({ response: res })
      })
    }
    await use()
  }, { auto: true }],
  app: async ({}, use) => {
    const app: App = {
      clientId: CLIENT_ID,
      request(extra = {}, clientId = CLIENT_ID) {
        const verifier = b64url(randomBytes(32))
        const state = b64url(randomBytes(8))
        const nonce = b64url(randomBytes(8))
        const params = new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: CLIENT_REDIRECT,
          scope: 'openid profile email offline_access',
          state,
          nonce,
          code_challenge: b64url(createHash('sha256').update(verifier).digest()),
          code_challenge_method: 'S256',
          ...extra,
        })
        return { url: `${MAIN_ORIGIN}/authorize?${params}`, state, nonce, verifier, params }
      },
      async returned(page, req) {
        await page.waitForURL((u) => u.origin === new URL(CLIENT_REDIRECT).origin, { timeout: 20_000 })
        const url = new URL(page.url())
        const got: AppReturn = { code: url.searchParams.get('code'), error: url.searchParams.get('error'), state: url.searchParams.get('state'), url }
        expect(got.state, 'the app gets its own state back').toBe(req.state)
        return got
      },
      async exchange(req, code, clientId = CLIENT_ID) {
        const body = new URLSearchParams({
          grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: CLIENT_REDIRECT, code_verifier: req.verifier,
        })
        const res = await fetch(`${MAIN_ORIGIN}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body })
        if (!res.ok) throw new Error(`POST /token answered ${res.status}: ${await res.text()}`)
        return (await res.json()) as { access_token: string; id_token?: string }
      },
    }
    await use(app)
  },
})

export { call, passwordLogin }

/**
 * Marks the running test as expected to fail until the named item of docs/designs/flows-and-contracts.md builds the
 * behaviour (Playwright then fails the run when the test starts to pass, so the mark cannot be forgotten). Set
 * `E2E_SHOW_GAPS=1` to run these tests as ordinary ones and see why they fail.
 */
export function waitsFor(item: string, what: string): void {
  test.fail(!process.env.E2E_SHOW_GAPS, `item ${item}: ${what}`)
}
