// Mock data for the account pages (src/pages/account). Shapes follow src/lib/api.ts and api-helpers.ts.
// `accountRoutes` is spread in front of the shared routes in index.mjs, so these answers win for account URLs.
// The patient has no password or authenticator (the passwordless states); the admin has both.
import { ADMIN_TOKEN } from './fixtures.mjs'

// The console mocks live in console.mjs (another page group); absent, there is nothing to hand back to.
const consoleRoutes = await import('./console.mjs').then((m) => m.consoleRoutes).catch(() => [])

const now = Date.now()
const ago = (mins) => new Date(now - mins * 60_000).toISOString()
const ahead = (mins) => new Date(now + mins * 60_000).toISOString()
const ok = (body) => ({ status: 200, body })
const unix = (mins) => Math.floor((now - mins * 60_000) / 1000)

const ME = 'u-patient-1'

const trustedDevices = [
  { id: 'td-1', device_name: 'MacBook Pro', browser: 'Safari 19', os: 'macOS 16', ip_address: '49.37.12.4', trusted_at: ago(60 * 24 * 40), last_used: ago(45) },
  { id: 'td-2', device_name: 'iPhone 16', browser: 'Treato app', os: 'iOS 19', ip_address: '106.51.2.9', trusted_at: ago(60 * 24 * 12), last_used: ago(60 * 6) },
  { id: 'td-3', device_name: 'Office desktop in the clinic reception, ground floor', browser: 'Chrome 141', os: 'Windows 11', ip_address: '157.45.1.200', trusted_at: ago(60 * 24 * 3), last_used: ago(60 * 30) },
]

const connectedApps = [
  { client_id: 'treato-health', client_name: 'Treato Health', scopes: ['openid', 'profile', 'email', 'phone'], authorized_at: ago(60 * 24 * 90), last_used: ago(20), first_party: true },
  { client_id: 'treato-clinic', client_name: 'Treato Clinic', scopes: ['openid', 'profile', 'org:read'], authorized_at: ago(60 * 24 * 30), last_used: ago(60 * 5), first_party: true },
  { client_id: 'lab-reports', client_name: 'Sunrise Diagnostics Lab Reports', scopes: ['openid', 'profile', 'email', 'phone', 'offline_access'], authorized_at: ago(60 * 24 * 7), last_used: null, first_party: false },
]

const apiKeys = [
  { id: 'k-1', name: 'CI pipeline', key_prefix: 'tk_live_8f3a', scopes: [], created_at: ago(60 * 24 * 60), last_used: ago(60 * 3) },
  { id: 'k-2', name: 'Local scripts', key_prefix: 'tk_live_c21d', scopes: [], created_at: ago(60 * 24 * 20), last_used: null },
]

const EVENTS = [
  ['login', 'Signed in with a one-time code', 'info', 'MacBook Pro', 'Hyderabad, India', '49.37.12.4'],
  ['failed_login', 'Failed sign-in attempt', 'warning', 'Windows PC', 'Unknown', '157.45.1.200'],
  ['password_change', 'Password changed', 'info', 'MacBook Pro', 'Hyderabad, India', '49.37.12.4'],
  ['totp_disable', 'Authenticator app turned off', 'critical', 'iPhone 16', 'Bengaluru, India', '106.51.2.9'],
  ['passkey_register', 'Passkey added', 'info', 'iPhone 16', 'Bengaluru, India', '106.51.2.9'],
  ['session_revoke', 'Session revoked', 'info', 'MacBook Pro', 'Hyderabad, India', '49.37.12.4'],
  ['profile_update', 'Profile updated', 'info', 'MacBook Pro', 'Hyderabad, India', '49.37.12.4'],
  ['email_change', 'Email changed', 'info', 'MacBook Pro', 'Hyderabad, India', '49.37.12.4'],
  ['logout', 'Signed out', 'info', 'iPhone 16', 'Bengaluru, India', '106.51.2.9'],
]
const activity = Array.from({ length: 9 }, (_, i) => {
  const [event_type, description, severity, device, location, ip_address] = EVENTS[i]
  return { id: `ev-${i + 1}`, event_type, description, severity, device, location, ip_address, timestamp: ago(25 + i * 340) }
})

const loginHistory = [
  { id: 'l-1', ip_address: '49.37.12.4', user_agent: 'Mozilla/5.0 Safari/605.1.15', device_name: 'MacBook Pro', location: 'Hyderabad, India', method: 'otp', success: true, created_at: ago(30) },
  { id: 'l-2', ip_address: '106.51.2.9', user_agent: 'Treato app', device_name: 'iPhone 16', location: 'Bengaluru, India', method: 'passkey', success: true, created_at: ago(60 * 26) },
  { id: 'l-3', ip_address: '157.45.1.200', user_agent: 'Mozilla/5.0 Chrome/141.0', location: 'Unknown', method: 'password', success: false, failure_reason: 'wrong_password', created_at: ago(60 * 50) },
  { id: 'l-4', ip_address: '49.37.12.4', user_agent: 'Mozilla/5.0 Firefox/142.0', device_name: 'Linux workstation', location: 'Hyderabad, India', method: 'magic_link', success: true, created_at: ago(60 * 74) },
  { id: 'l-5', ip_address: '2405:201:c01a:5000:1c2f:9a77:8d41:7c3e', user_agent: 'Mozilla/5.0 Safari/605.1.15', location: 'Vijayawada, India', success: false, failure_reason: 'otp_expired', created_at: ago(60 * 96) },
]

const recoveryContacts = [
  { id: 'rc-1', contact_phone: '+919876512345', contact_name: 'Lakshmi Kumar', relationship: 'Family', is_active: true, created_at: ago(60 * 24 * 40) },
  { id: 'rc-2', contact_phone: '+919845012345', contact_name: 'Dr. Venkata Subramanian', relationship: 'Doctor', is_active: true, created_at: ago(60 * 24 * 9) },
]

// ── Organizations ────────────────────────────────────────────────────
const node = (id, name, kind, children = [], status = 'active') => ({ id, name, slug: name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), kind, status, parent_id: null, children })
const sunrise = node('o-1', 'Sunrise Clinic', 'clinic', [
  node('o-1a', 'Cardiology', 'department'),
  node('o-1b', 'Paediatrics and Neonatal Intensive Care Unit', 'department', [node('o-1b1', 'Night shift', 'department', [], 'suspended')]),
])
const trees = {
  'o-1': { ancestors: [], tree: sunrise },
  'o-1a': { ancestors: [{ id: 'o-1', name: 'Sunrise Clinic', slug: 'sunrise-clinic', kind: 'clinic', status: 'active', parent_id: null }], tree: sunrise.children[0] },
  'o-2': { ancestors: [], tree: node('o-2', 'Apollo Network', 'hospital') },
}
const orgs = [
  { id: 'o-1', name: 'Sunrise Clinic', slug: 'sunrise-clinic', domains: ['sunriseclinic.example'], has_sso: false, created_at: ago(60 * 24 * 200) },
  { id: 'o-1a', name: 'Cardiology', slug: 'cardiology', domains: [], has_sso: false, created_at: ago(60 * 24 * 100) },
  { id: 'o-2', name: 'Apollo Network', slug: 'apollo-network', domains: ['apollo.example'], has_sso: true, created_at: ago(60 * 24 * 320) },
]
const ALL_SCOPES = ['org:members:read', 'org:members:write', 'org:settings:write', 'org:billing:write', 'org:credentials:write',
  'org:patients:read', 'org:patients:write', 'org:appointments:read', 'org:appointments:write', 'org:prescriptions:write']
const roles = [
  { id: 'r-1', name: 'owner', display_name: 'Owner', scopes: ALL_SCOPES },
  { id: 'r-2', name: 'admin', display_name: 'Admin', scopes: ALL_SCOPES },
  { id: 'r-3', name: 'doctor', display_name: 'Doctor', scopes: ['org:patients:read', 'org:patients:write', 'org:appointments:read', 'org:appointments:write', 'org:prescriptions:write'] },
  { id: 'r-4', name: 'receptionist', display_name: 'Receptionist', scopes: ['org:patients:read', 'org:appointments:read', 'org:appointments:write'] },
  { id: 'r-5', name: 'member', display_name: 'Member', scopes: ['org:members:read'] },
]
// Custom roles (server migration 095): an organization's own scope bundles.
const customRoles = [
  { id: 'cr-1', slug: 'front-desk-billing', name: 'custom:front-desk-billing', display_name: 'Front desk with billing view', description: 'Reception plus the billing desk', scopes: ['org:appointments:read', 'org:appointments:write', 'org:patients:read', 'org:billing:write'], member_count: 3, version: 2 },
  { id: 'cr-2', slug: 'ward-viewer', name: 'custom:ward-viewer', display_name: 'Ward viewer', description: null, scopes: ['org:patients:read', 'org:appointments:read'], member_count: 0, version: 1 },
]
const members = [
  { id: 'm-1', user_id: ME, role: 'owner', joined_at: ago(60 * 24 * 200), has_sso_identity: false, status: 'active', roles: ['owner'], name: 'Ravi Kumar', email_masked: 'r***@example.com', phone_masked: '***9022' },
  { id: 'm-2', user_id: 'u-cx-4', role: 'admin', joined_at: ago(60 * 24 * 120), has_sso_identity: true, status: 'active', roles: ['admin', 'doctor'], custom_roles: [{ id: 'cr-2', slug: 'ward-viewer', display_name: 'Ward viewer' }], name: 'Meera Subramanian', email_masked: 'm***@sunriseclinic.example' },
  { id: 'm-3', user_id: 'u-cx-9', role: 'member', joined_at: ago(60 * 24 * 40), has_sso_identity: false, status: 'invited', roles: ['receptionist'], phone_masked: '***1234' },
  { id: 'm-4', user_id: '3f9c1b7a-52d1-4c0e-9d6a-0d4e11aa77f0', role: 'member', joined_at: ago(60 * 24 * 5), has_sso_identity: false, status: 'suspended', roles: ['member'] },
]
const invitations = [
  { id: 'i-1', organization_id: 'o-1', identifier: 'new.doctor@sunriseclinic.example', kind: 'email', roles: ['doctor'], custom_role_ids: ['cr-1'], status: 'pending', created_at: ago(60 * 24 * 2), expires_at: ahead(60 * 24 * 5) },
  { id: 'i-2', organization_id: 'o-1', identifier: '+919845098765', kind: 'phone', roles: ['receptionist', 'member'], status: 'pending', created_at: ago(60 * 5), expires_at: ahead(60 * 24 * 6) },
  { id: 'i-3', organization_id: 'o-1', identifier: 'lab.partner@sunriseclinic.example', kind: 'email', roles: ['member'], status: 'expired', created_at: ago(60 * 24 * 12), expires_at: ago(60 * 24 * 5) },
]
const audit = Array.from({ length: 8 }, (_, i) => ({
  id: `a-${i + 1}`,
  key: ['org.member.role_changed', 'org.invitation.created', 'org.settings.updated', 'org.member.removed', 'org.jit.updated', 'org.child.created', 'org.invitation.revoked', 'org.mfa.required'][i],
  timestamp: ago(60 * (i + 1) * 7),
  user_id: ME,
  actor: i % 3 === 2 ? null : { type: 'user', id: ME, name: 'Ravi Kumar' },
  targets: [],
  result: i === 3 ? 'denied' : 'success',
  details: i % 2 === 0 ? 'roles: doctor, receptionist' : null,
}))

const orgId = (m) => decodeURIComponent(m[1])

// The console mocks answer /organizations/:id and /organizations/:id/members for the admin token. This file is
// registered before them (index.mjs), so for the admin token these two hand the request back to the console routes.
const patientOr = (method, pattern, handler) => [method, pattern, (m, ctx) => {
  if (ctx.token === ADMIN_TOKEN) {
    const hit = consoleRoutes.find(([meth, pat]) => meth === method && pat.test(m.input))
    if (hit) return hit[2](m, ctx)
  }
  return handler(m, ctx)
}]

export const accountRoutes = [
  ['POST', /^\/account\/reauth\/otp$/, () => ok({ request_id: 'ro-1', destination_hint: '***9022' })],
  ['POST', /^\/account\/email\/change\/otp$/, () => ok({ request_id: 'ro-2', phone_hint: 'a••••@example.com', channel: 'email', destination_hint: 'a••••@example.com', message: 'sent' })],
  // Security
  ['GET', /^\/2fa\/totp\/status$/, (_m, { token }) => ok({ enabled: token === ADMIN_TOKEN })],
  ['GET', /^\/2fa\/passkeys$/, (_m, { token }) => ok({
    passkeys: token === ADMIN_TOKEN
      ? [
          { id: 'pk-1', name: 'MacBook Pro, Touch ID', created_at: unix(60 * 24 * 60), last_used_at: unix(60 * 3), platform: 'macos' },
          { id: 'pk-2', name: 'iPhone 16', created_at: unix(60 * 24 * 12), last_used_at: null, platform: 'ios' },
        ]
      : [],
  })],
  ['GET', /^\/2fa\/backup\/count$/, (_m, { token }) => ok({ count: token === ADMIN_TOKEN ? 8 : 0 })],
  ['GET', /^\/security-score$/, () => ok({ score: 72, recommendations: ['Add a passkey', 'Add a recovery contact', 'Turn on an authenticator app'] })],
  ['GET', /^\/security\/login-history$/, () => ok(loginHistory)],

  // Lists
  ['GET', /^\/account\/devices$/, () => ok({ devices: trustedDevices })],
  ['GET', /^\/apps$/, () => ok({ apps: connectedApps })],
  ['GET', /^\/account\/api-keys$/, () => ok({ api_keys: apiKeys })],
  ['GET', /^\/account\/activity$/, () => ok({ events: activity, next_cursor: 'older' })],
  ['GET', /^\/recovery\/contacts$/, () => ok({ contacts: recoveryContacts })],

  // Organizations
  ['GET', /^\/organizations$/, () => ok(orgs)],
  ['GET', /^\/organizations\/([^/]+)\/tree$/, (m) => ok(trees[orgId(m)] ?? trees['o-1'])],
  ['GET', /^\/organizations\/([^/]+)\/scopes$/, (m) => ok({
    scopes: ALL_SCOPES.map((name) => ({ name })),
    roles,
    custom_roles: customRoles,
    my_scopes: orgId(m) === 'o-2' ? ['org:read'] : ['org:members:write', 'org:settings:write', 'org:credentials:write'],
  })],
  // API keys and machine apps (Wave 4, M4). Displays only: the secret is never in a list.
  ['GET', /^\/organizations\/([^/]+)\/developer\/scopes$/, () => ok({ scopes: [
    { name: 'events:read', description: "Read the organization's event feed" },
    { name: 'org:members:read', description: "Read the organization's members" },
  ] })],
  ['GET', /^\/organizations\/([^/]+)\/api-keys$/, () => ok({ api_keys: [
    { id: 'k1', display: 'lsk_dev_Qx7Lp2…9fKa', name: 'Billing sync', scopes: ['events:read'], status: 'active', created_by: 'u-cx-1', created_at: ago(60 * 24 * 20), expires_at: ago(-60 * 24 * 70), last_used_at: ago(35), revoked_at: null, revoked_by: null },
    { id: 'k2', display: 'lsk_dev_Zm41Rt…c3Dq', name: 'Reporting export', scopes: ['events:read', 'org:members:read'], status: 'active', created_by: 'u-cx-1', created_at: ago(60 * 24 * 5), expires_at: ago(-60 * 24 * 85), last_used_at: null, revoked_at: null, revoked_by: null },
    { id: 'k3', display: 'lsk_dev_Aa91Bc…77Ye', name: 'Old integration', scopes: ['events:read'], status: 'revoked', created_by: 'u-cx-1', created_at: ago(60 * 24 * 90), expires_at: ago(-60 * 24 * 10), last_used_at: ago(60 * 24 * 40), revoked_at: ago(60 * 24 * 30), revoked_by: 'u-cx-1' },
  ] })],
  ['GET', /^\/organizations\/([^/]+)\/machine-apps$/, () => ok({ machine_apps: [
    { client_id: 'm2m_0123456789abcdef0123456789abcdef', name: 'Lab results feed', scopes: ['events:read', 'org:members:read'], created_by: 'u-cx-1', created_at: ago(60 * 24 * 12), disabled_at: null, credentials: [
      { id: 'c1', display: 'lsm_dev_Hk22Wp…x9Z1', hint: 'x9Z1', status: 'active', created_by: 'u-cx-1', created_at: ago(60 * 24 * 12), expires_at: ago(-60 * 24 * 300), last_used_at: ago(4), revoked_at: null },
      { id: 'c2', display: 'lsm_dev_Rt50Ln…b0Qe', hint: 'b0Qe', status: 'revoked', created_by: 'u-cx-1', created_at: ago(60 * 24 * 80), expires_at: ago(-60 * 24 * 100), last_used_at: ago(60 * 24 * 13), revoked_at: ago(60 * 24 * 12) },
    ] },
    { client_id: 'm2m_fedcba9876543210fedcba9876543210', name: 'Pharmacy gateway', scopes: ['events:read'], created_by: 'u-cx-1', created_at: ago(60 * 24 * 2), disabled_at: null, credentials: [] },
  ] })],
  // An organization's own webhooks (org-webhooks design). Displays only: the secret is never in a list.
  ['GET', /^\/organizations\/([^/]+)\/webhooks$/, (m) => ok({
    webhooks: [
      { id: 'ow1', organization_id: orgId(m), url: 'https://hooks.sunriseclinic.example/treato/members', events: ['Organization.Membership.Updated', 'Organization.Invitation.Accepted'], include_pii: false, enabled: true, description: 'Staff roster sync', created_at: ago(60 * 24 * 9), updated_at: ago(60 * 24 * 9), suspended_at: null, suspended_by: null },
      { id: 'ow2', organization_id: orgId(m), url: 'https://hooks.sunriseclinic.example/treato/security', events: ['Security.Alert'], include_pii: true, enabled: true, description: null, created_at: ago(60 * 24 * 30), updated_at: ago(60 * 24 * 2), suspended_at: ago(60 * 5), suspended_by: 'system' },
    ],
    allowed_events: [
      { event: 'Organization.Created', description: 'An organization was created.' },
      { event: 'Organization.Data.Updated', description: "An organization's details or settings changed." },
      { event: 'Organization.Membership.Updated', description: 'A member was added, removed or had their roles changed.' },
      { event: 'Organization.Invitation.Created', description: 'An invitation to an organization was sent.' },
      { event: 'Organization.Invitation.Accepted', description: 'An invitation to an organization was accepted.' },
      { event: 'Security.Alert', description: 'A security event for the owners: sign-in policy, SSO, directory and setup-link changes.' },
    ],
    limit: 5,
    can_send_personal_data: true,
  })],
  ['GET', /^\/organizations\/([^/]+)\/webhooks\/([^/]+)\/deliveries$/, () => ok({ deliveries: [
    { id: 'd1', webhook_id: 'ow1', event_type: 'Organization.Membership.Updated', status: 'delivered', attempts: 1, status_code: 200, response_body: 'ok', last_error: null, next_attempt_at: null, last_attempt_at: ago(12), created_at: ago(12), delivered_at: ago(12), audit_id: 'a1', replay_of: null },
    { id: 'd2', webhook_id: 'ow1', event_type: 'Organization.Invitation.Accepted', status: 'pending', attempts: 2, status_code: 503, response_body: null, last_error: 'receiver answered 503', next_attempt_at: ago(-20), last_attempt_at: ago(5), created_at: ago(40), delivered_at: null, audit_id: 'a2', replay_of: null },
  ], next_cursor: null })],
  patientOr('GET', /^\/organizations\/([^/]+)\/members$/, () => ok(members)),
  ['GET', /^\/organizations\/([^/]+)\/invitations$/, () => ok(invitations)],
  ['GET', /^\/organizations\/([^/]+)\/jit$/, () => ok({
    email_domains: [{ domain: 'sunriseclinic.example', verified: true }, { domain: 'sunrise-clinic-group.example', verified: false }],
    roles: [{ id: 'r-5', name: 'member', display_name: 'Member' }],
  })],
  ['GET', /^\/organizations\/([^/]+)\/audit$/, () => ok({ events: audit, next_cursor: 'more' })],
  patientOr('GET', /^\/organizations\/([^/]+)$/, (m) => ok({ id: orgId(m), name: 'Sunrise Clinic', is_mfa_required: true })),
]
