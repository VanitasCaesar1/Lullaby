// The harness's fake API. `answer(method, pathname, search, token)` returns { status, body } or null (unmocked).
// `token` is who is signed in: mock-admin, mock-member, mock-support or mock-read-only (see fixtures.mjs), or '' for nobody. The harness derives it
// from the cookie session it fakes (session.mjs), or from an explicit bearer.
import * as f from './fixtures.mjs'
import { consoleRoutes } from './console.mjs'
import { signinRoutes } from './signin.mjs'
import { accountRoutes } from './account.mjs'
import { w2cRoutes } from './w2c.mjs'
import { setupRoutes } from './setup.mjs'
import { directoryRoutes } from './directory.mjs'
import { brandingRoutes } from './branding.mjs'

const ok = (body) => ({ status: 200, body })

/** [method, pattern, handler(match, ctx)]. First match wins. */
const routes = [
  ...brandingRoutes,
  ...accountRoutes,
  ...w2cRoutes,
  ...setupRoutes,
  ...directoryRoutes,
  ...consoleRoutes,
  ...signinRoutes,
  ['GET', /^\/profile$/, (_m, { token }) => (f.profiles[token] ? ok(f.profiles[token]) : { status: 401, body: { error: 'Not signed in' } })],

  // Admin console
  ['GET', /^\/admin\/stats\/enhanced$/, () => ok(f.enhancedStats)],
  ['GET', /^\/admin\/stats$/, () => ok(f.enhancedStats)],
  ['GET', /^\/admin\/security\/events$/, () => ok({ events: f.securityEvents, total: f.securityEvents.length })],
  ['GET', /^\/health\/detailed$/, () => ok(f.serverHealth)],
  ['GET', /^\/admin\/users$/, () => ok({ users: f.users, total: f.users.length, limit: 25, offset: 0 })],
  ['GET', /^\/admin\/users\/([^/]+)$/, (m) => ok(f.users.find((u) => u.id === m[1]) ?? f.users[0])],
  ['GET', /^\/admin\/sessions$/, () => ok({ sessions: f.adminSessions, total: f.adminSessions.length })],
  ['GET', /^\/admin\/organizations$/, () => ok({ organizations: f.organizations, total: f.organizations.length })],
  ['GET', /^\/admin\/audit$/, () => ok({ logs: [] })],
  ['GET', /^\/admin\/impersonation-logs$/, () => ok({ logs: [] })],
  ['GET', /^\/admin\/webhooks$/, () => ok(f.webhooks)],
  ['GET', /^\/groups$/, () => ok(f.groups)],
  ['GET', /^\/clients$/, () => ok(f.clients)],
  ['GET', /^\/apps$/, () => ok([])],

  // Account
  ['GET', /^\/sessions$/, () => ok(f.mySessions)],
  ['GET', /^\/security-score$/, () => ok({ score: 72, recommendations: ['Add a passkey', 'Add a recovery contact'] })],
  ['GET', /^\/security\/login-history$/, () => ok(f.loginHistory)],
  ['GET', /^\/2fa\/totp\/status$/, (_m, { token }) => ok({ enabled: !!f.profiles[token]?.has_totp })],
  ['GET', /^\/2fa\/passkeys$/, () => ok([])],
  ['GET', /^\/2fa\/backup\/count$/, () => ok({ remaining: 8 })],
  ['GET', /^\/account\/sso-links$/, () => ok({ links: [
    { organization_id: 'org-globex', organization_name: 'Globex', linked_at: '2026-10-12T09:30:00Z', linked_via: 'proof' },
    { organization_id: 'org-initech', organization_name: 'Initech', linked_at: '2026-10-20T11:00:00Z', linked_via: 'email_code' },
  ] })],
  ['GET', /^\/credentials$/, () => ok(f.credentials)],
  ['GET', /^\/recovery\/contacts$/, () => ok([])],
  ['GET', /^\/account\/devices$/, () => ok([])],
  ['GET', /^\/account\/api-keys$/, () => ok([])],
  ['GET', /^\/account\/activity$/, () => ok({ events: [] })],
  ['GET', /^\/organizations$/, () => ok(f.organizations.slice(0, 1).map((o) => ({ ...o, has_sso: false })))],
  ['GET', /^\/scopes$/, () => ok([])],
  ['GET', /^\/sign-in-experience$/, () => ok({})],
]

export function answer(method, pathname, token, search = '', body = undefined) {
  for (const [m, pattern, handler] of routes) {
    if (m !== method) continue
    const match = pathname.match(pattern)
    if (match) return handler(match, { token, search, body })
  }
  return null
}
