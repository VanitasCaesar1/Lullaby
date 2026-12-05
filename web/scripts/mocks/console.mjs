// Mock data for the admin console pages (src/pages/dashboard). Shapes follow src/lib/api.ts and api-helpers.ts.
// Volumes are realistic on purpose: 57 users, 312 security events, long emails, a suspended and a locked user.
// `consoleRoutes` is spread in front of the shared routes in index.mjs, so these answers win for console URLs.
import { VISUAL_NOW } from './clock.mjs'
const now = VISUAL_NOW
const ago = (mins) => new Date(now - mins * 60_000).toISOString()
const ahead = (mins) => new Date(now + mins * 60_000).toISOString()
const ok = (body) => ({ status: 200, body })

const FIRST = ['Asha', 'Daniel', 'Sofia', 'Kenji', 'Maria', 'Liam', 'Amara', 'Lucas', 'Priya', 'Mateo', 'Chloe', 'Omar', 'Ingrid', 'Wei', 'Fatima', 'Noah', 'Elena', 'Tomasz', 'Aiko', 'Samuel', 'Leila', 'Jonas', 'Nadia', 'Pedro', 'Hannah']
const LAST = ['Verma', 'Okafor', 'Lindqvist', 'Mori', 'Gonzalez', 'Brennan', 'Nwosu', 'Martin', 'Shah', 'Rossi', 'Dubois', 'Haddad', 'Larsen', 'Chen', 'Kowalski']
const DOMAINS = ['example.com', 'example.org', 'acme.example', 'northwind.example', 'northwind-traders-international.example', 'mail.example']
// Fictional numbers only: US 555-01xx, UK 020 7946 0xxx (Ofcom drama range), Australia 0491 570 xxx (ACMA range).
const phoneFor = (i) => [
  `+1415555${String(100 + (i % 100)).padStart(4, '0')}`,
  `+442079460${String(100 + i).padStart(3, '0')}`,
  `+61491570${String(100 + i).padStart(3, '0')}`,
][i % 3]

export const users = Array.from({ length: 57 }, (_, i) => {
  const first = FIRST[i % FIRST.length]
  const last = LAST[(i * 7) % LAST.length]
  const long = i % 9 === 4
  const email = long
    ? `${first}.${last}.customer-success.operations@northwind-traders-international.example`.toLowerCase()
    : `${first}.${last[0]}${i}@${DOMAINS[i % DOMAINS.length]}`.toLowerCase()
  const suspended = i === 2 || i % 17 === 5
  const locked = i === 4 || i === 31
  return {
    id: `u-cx-${i + 1}`,
    email,
    email_verified: i % 6 !== 3,
    name: i % 13 === 8 ? null : `${first} ${last}`,
    phone: i % 4 === 1 ? null : phoneFor(i),
    status: suspended ? 'suspended' : 'active',
    role: i === 1 ? 'admin' : i === 0 ? 'super_admin' : i === 3 ? 'support' : i === 5 ? 'read_only' : i % 19 === 7 ? 'admin' : 'user',
    created_at: ago(60 * 24 * (12 + i * 9)),
    last_login_at: i % 10 === 6 ? null : ago(25 + i * 83),
    has_2fa: i % 3 !== 1,
    failed_login_attempts: locked ? 5 : i % 7 === 3 ? 2 : 0,
    locked_until: locked ? ahead(18) : null,
  }
})

const devices = [
  ['iPhone 16', 'mobile', 'iOS 19', 'Safari', 'Lisbon', 'Portugal'],
  ['MacBook Pro 14"', 'desktop', 'macOS 16', 'Chrome', 'Toronto', 'Canada'],
  ['Pixel 9', 'mobile', 'Android 16', 'Chrome', 'Berlin', 'Germany'],
  ['Windows PC', 'desktop', 'Windows 11', 'Edge', 'Sydney', 'Australia'],
  ['Galaxy S25', 'mobile', 'Android 16', 'Samsung Internet', 'Mexico City', 'Mexico'],
]

export const adminSessions = Array.from({ length: 63 }, (_, i) => {
  const u = users[i < 3 ? 0 : (i * 5) % users.length]
  const d = devices[i % devices.length]
  return {
    id: `s-cx-${i + 1}`,
    user_id: u.id,
    user_email: i % 11 === 10 ? null : u.email,
    user_agent: 'Mozilla/5.0 (compatible; AcmeApp/4.2)',
    ip_address: i % 8 === 7 ? '2001:db8:5:1::7a' : `198.51.100.${4 + i}`,
    device_name: i % 12 === 9 ? null : d[0],
    device_type: d[1],
    os: d[2],
    browser: d[3],
    country: d[5],
    city: d[4],
    created_at: ago(90 + i * 47),
    expires_at: ahead(60 * 24 * (1 + (i % 6))),
  }
})

const ACTIONS = [
  ['login_failed', 'warning', 'Wrong password'],
  ['mfa_enabled', 'info', 'TOTP enrolled'],
  ['account_locked', 'critical', '5 failed attempts'],
  ['password_changed', 'info', null],
  ['new_device', 'info', 'Pixel 9, Android 16'],
  ['otp_rate_limited', 'warning', 'Too many code requests from one number'],
  ['user_suspended', 'warning', 'Suspended by an admin: repeated abuse reports from other members'],
  ['impossible_travel', 'critical', 'Signed in from Toronto, then Frankfurt 40 minutes later'],
]
export const securityEvents = Array.from({ length: 50 }, (_, i) => {
  const [action, severity, details] = ACTIONS[(i * 3) % ACTIONS.length]
  const u = users[(i * 4) % users.length]
  return {
    id: `se-cx-${i + 1}`,
    user_id: u.id,
    user_email: i % 10 === 9 ? null : u.email,
    action,
    ip_address: i % 9 === 8 ? '2001:db8:5:1::7' : `203.0.113.${19 + i}`,
    details,
    severity,
    timestamp: ago(4 + i * 29),
  }
})

export const organizations = Array.from({ length: 31 }, (_, i) => {
  const names = [['Northwind Traders', 'northwind'], ['Acme Corporation', 'acme'], ['Globex', 'globex'], ['Initech', 'initech'], ['Umbrella Studio and Creative Production Collective', 'umbrella-studio'], ['Hooli Engineering', 'hooli']]
  const [base, baseSlug] = names[i % names.length]
  const n = i >= names.length ? Math.floor(i / names.length) + 1 : 0
  const name = n ? `${base} ${n}` : base
  const slug = n ? `${baseSlug}-${n}` : baseSlug
  return {
    id: `o-cx-${i + 1}`,
    name,
    slug,
    kind: ['organization', 'organization', 'team', 'organization', 'department', 'organization'][i % 6],
    member_count: [14, 220, 6, 38, 9, 121][i % 6] + i,
    has_sso: i % 5 === 1,
    domains: i % 3 === 2 ? [] : [`${slug.slice(0, 18)}.example`, ...(i % 4 === 0 ? ['alt.example'] : [])],
    created_at: ago(60 * 24 * (20 + i * 11)),
    // Two archived organizations (the list hides them unless ?status=archived or all).
    status: i === 3 || i === 10 ? 'archived' : 'active',
    ...(i === 3 || i === 10 ? { archived_at: ago(60 * 24 * 6) } : {}),
  }
})

const orgMembers = Array.from({ length: 9 }, (_, i) => ({
  id: `om-${i + 1}`,
  user_id: users[i + 3].id,
  role: ['owner', 'admin', 'member', 'member', 'member', 'admin', 'member', 'member', 'member'][i],
  joined_at: ago(60 * 24 * (10 + i * 5)),
  has_sso_identity: i % 2 === 0,
  status: i === 6 ? 'suspended' : 'active',
  roles: i === 1 ? ['member'] : [],
  name: users[i + 3].name ?? undefined,
  email_masked: `${users[i + 3].email[0]}***@${users[i + 3].email.split('@')[1]}`,
  phone_masked: '***' + String(1003 + i),
  // Platform admins also get the full contact (organizations, end to end).
  email: users[i + 3].email,
  phone: users[i + 3].phone ?? undefined,
}))

export const auditEvents = Array.from({ length: 50 }, (_, i) => {
  const keys = ['Interaction.SignIn', 'Interaction.SignIn.Failed', 'Admin.User.Suspend', 'Admin.Client.Update', 'Org.Member.Add', 'Admin.Secrets.Rotate']
  const key = keys[i % keys.length]
  const u = users[(i * 3) % users.length]
  return {
    id: `a1b2c3d4-${String(1000 + i)}-4e5f-8a9b-0c1d2e3f4a5b`,
    key,
    timestamp: ago(6 + i * 41),
    user_id: u.id,
    action: key,
    actor: i % 7 === 6 ? null : { type: 'user', id: u.id, name: u.name ?? undefined },
    targets: i % 3 === 0 ? [{ type: 'user', id: users[(i + 5) % users.length].id, name: users[(i + 5) % users.length].name ?? undefined }] : [],
    context: { ip: `198.51.100.${4 + i}`, user_agent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0)', request_id: `req-${i}`, client_id: 'acme-web' },
    organization_id: i % 5 === 0 ? 'o-cx-1' : null,
    result: key.endsWith('Failed') ? 'failed' : 'success',
    error: key.endsWith('Failed') ? 'invalid_credentials' : null,
    metadata: i % 4 === 0 ? { reason: 'abuse report', ticket: 'SUP-2041' } : null,
    details: null,
    hash: `9f${i}c0ffee`.padEnd(64, 'a'),
    prev_hash: i === 0 ? null : `8e${i}c0ffee`.padEnd(64, 'b'),
  }
})

const impersonation = Array.from({ length: 9 }, (_, i) => ({
  id: `imp-${i + 1}`,
  admin_id: 'u-cx-1',
  admin_email: users[0].email,
  target_user_id: users[(i * 5 + 3) % users.length].id,
  target_user_email: users[(i * 5 + 3) % users.length].email,
  reason: ['Customer could not receive a sign-in code; reproducing on their account', 'Team admin reports a missing invitation; checking what the member sees', 'Support ticket SUP-2041: duplicate profile merge check'][i % 3],
  started_at: ago(30 + i * 700),
  expires_at: i === 0 ? ahead(11) : ago(10 + i * 700),
  ended_at: i === 0 || i % 4 === 0 ? null : ago(5 + i * 700),
  end_reason: i === 2 ? 'ended by admin' : null,
  ip_address: '198.51.100.4',
}))

const hooks = [
  { id: 'w-cx-1', url: 'https://hooks.example.com/auth/events/production-primary-receiver', events: ['user.created', 'login.failed', 'user.suspended'], include_pii: false, enabled: true, description: 'Main backend', created_at: ago(60 * 24 * 40), updated_at: ago(60 * 24 * 3) },
  { id: 'w-cx-2', url: 'https://example.com/webhooks/identity', events: [], include_pii: true, enabled: false, description: null, created_at: ago(60 * 24 * 90), updated_at: ago(60 * 24 * 90) },
  { id: 'w-cx-3', url: 'https://hooks.northwind.example', url_masked: true, events: ['Organization.Membership.Updated'], include_pii: false, enabled: true, description: null, created_at: ago(60 * 24 * 9), updated_at: ago(60 * 24 * 9), organization_id: '0b6c5f7a-1111-4222-8333-444455556666', suspended_at: null, suspended_by: null },
  { id: 'w-cx-4', url: 'https://hooks.globex.example', url_masked: true, events: ['Security.Alert'], include_pii: false, enabled: true, description: null, created_at: ago(60 * 24 * 30), updated_at: ago(60 * 24 * 2), organization_id: '7d2e9a10-aaaa-4bbb-8ccc-ddddeeeeffff', suspended_at: ago(60 * 5), suspended_by: 'system' },
]
const deliveries = Array.from({ length: 6 }, (_, i) => ({
  id: `dl-${i + 1}`, webhook_id: 'w-cx-1', event_type: ['user.created', 'login.failed'][i % 2],
  status: ['delivered', 'delivered', 'failed', 'pending', 'delivered', 'failed'][i], attempts: [1, 1, 5, 2, 1, 3][i],
  status_code: [200, 200, 502, null, 204, 500][i], response_body: null,
  last_error: i === 2 ? 'Bad gateway from receiver' : null, next_attempt_at: i === 3 ? ahead(4) : null,
  last_attempt_at: ago(10 + i * 90), created_at: ago(12 + i * 90), delivered_at: null, audit_id: null, replay_of: i === 4 ? 'dl-3' : null,
}))

const signInExperience = {
  sign_in: [
    { identifier: 'phone', verification_code: true, password: false, is_password_primary: false, magic_link: false },
    { identifier: 'email', verification_code: true, password: true, is_password_primary: false, magic_link: true },
  ],
  sign_up: { identifiers: ['phone', 'email'], password: false, verify: true },
  social: ['microsoft'],
  mfa: { factors: ['totp', 'webauthn', 'backup_code'], policy: 'prompt_only_at_sign_in', adaptive: { new_country: true, untrusted_device: false, inactivity_days: 30, geo_velocity: true } },
  passkey_sign_in: true,
  password_policy: { min_length: 10, max_length: 128, require_uppercase: true, require_lowercase: true, require_digit: true, require_special: false, password_history_count: 5, max_age_days: 0, expiry_warning_days: 0, reject_breached: true, breach_check_mode: 'enforce' },
  captcha: { provider: 'turnstile', site_key: '0x4AAAAAAA-demo-site-key', exempt_native_clients: true },
}

const clients = [
  { client_id: 'acme-mobile', name: 'Acme Mobile', redirect_uris: ['https://acme.example/auth/callback', 'acme-mobile://auth/callback'], scopes: ['openid', 'profile', 'email', 'phone', 'offline_access'], client_type: 'public', first_party: true, description: 'The iOS and Android app', created_at: ago(60 * 24 * 300) },
  { client_id: 'acme-web', name: 'Acme Web', redirect_uris: ['https://app.acme.example/auth/callback'], scopes: ['openid', 'profile', 'email'], client_type: 'confidential', first_party: true, description: 'The web app', created_at: ago(60 * 24 * 250) },
  { client_id: 'partner-analytics-dashboard-with-a-long-identifier', name: 'Globex analytics dashboard', redirect_uris: ['https://portal.globex-analytics.example/oauth/callback/acme', 'https://staging.portal.globex-analytics.example/oauth/callback/acme'], scopes: ['openid', 'profile'], client_type: 'confidential', first_party: false, description: null, created_at: ago(60 * 24 * 40) },
]

const userDetail = (u) => ({
  ...u,
  phone_verified: !!u.phone && u.id !== 'u-cx-5',
  phone_only: false,
  locked: !!u.locked_until,
  suspension: u.status === 'suspended' ? { reason: 'Repeated abuse reports from other members', set_at: ago(60 * 30), set_by: 'u-cx-1' } : null,
  invitation: u.id === 'u-cx-12' ? { channel: 'email', invited_at: ago(60 * 20), invited_by: 'u-cx-1', last_sent_at: ago(60 * 20), send_count: 2, pending: true } : null,
})

const emailSecretSpecs = { resend: [{ name: 'api_key', label: 'API key', shows_last4: true }], smtp: [{ name: 'smtp_password', label: 'SMTP password', shows_last4: false }], webhook: [{ name: 'webhook_secret', label: 'Signing secret', shows_last4: true }], log: [] }
const smsSecretSpecs = { twilio: [{ name: 'twilio_auth_token', label: 'Auth token', shows_last4: true }], webhook: [{ name: 'webhook_secret', label: 'Signing secret', shows_last4: true }], message_central: [{ name: 'message_central_password', label: 'Password', shows_last4: false }], log: [] }
const messaging = {
  production: false,
  secrets_encrypted: true,
  email: {
    channel: 'email', source: 'database', provider: 'resend', load_error: null,
    saved: { provider: 'resend', settings: { from_email: 'no-reply@northwind-traders-international.example', from_name: 'Northwind Accounts' }, secrets: [{ name: 'api_key', label: 'API key', set: true, last4: 'q7Zk', set_at: ago(60 * 26) }], updated_at: ago(60 * 26), updated_by: 'u-cx-1' },
    environment: { provider: 'smtp', settings: { from_email: 'id@northwind.example', smtp_host: 'smtp.northwind.example', smtp_port: 587, smtp_security: 'starttls', smtp_username: 'lullaby' }, secrets: [{ name: 'smtp_password', set: true }] },
    status: { provider: 'resend', last_success_at: ago(4), last_failure_at: ago(60 * 3), last_error_class: 'rejected', last_error: 'Resend returned 403 (validation_error)' },
    providers: ['resend', 'smtp', 'webhook', 'log'].map((id) => ({ id, secrets: emailSecretSpecs[id], allowed: true })),
  },
  sms: {
    channel: 'sms', source: 'environment', provider: 'twilio', load_error: null, saved: null,
    environment: { provider: 'twilio', settings: { twilio_account_sid: 'AC3f1c9e0b7d2a4c6e8f0a1b2c3d4e5f60', twilio_from: '+14155550142' }, secrets: [{ name: 'twilio_auth_token', set: true }] },
    status: null,
    providers: ['twilio', 'webhook', 'message_central', 'log'].map((id) => ({ id, secrets: smsSecretSpecs[id], allowed: true })),
  },
  message_kinds: [{"id": "email_code", "channel": "email", "name": "Email code", "description": "A one-time code to sign in, sign up, confirm a sensitive change, recover an account or merge two accounts."}, {"id": "magic_link", "channel": "email", "name": "Sign-in link", "description": "A one-time link that signs in, or creates the account for a new address."}, {"id": "email_verification", "channel": "email", "name": "Email verification", "description": "A link that proves the person owns the address."}, {"id": "password_reset", "channel": "email", "name": "Password reset", "description": "A link to choose a new password, asked for by the person or sent by an administrator."}, {"id": "email_change", "channel": "email", "name": "Email change", "description": "A link to the new address that confirms an email change."}, {"id": "welcome", "channel": "email", "name": "Welcome", "description": "Sent once when an account is created with a password."}, {"id": "user_invitation", "channel": "email", "name": "Account invitation", "description": "An administrator created the account; the link sets its password."}, {"id": "organization_invitation", "channel": "email", "name": "Organization invitation", "description": "An invitation to join an organization."}, {"id": "new_sign_in", "channel": "email", "name": "New sign-in alert", "description": "A sign-in from a device or place the account has not used before."}, {"id": "password_changed", "channel": "email", "name": "Password changed", "description": "The account's password was changed or set."}, {"id": "two_factor_enabled", "channel": "email", "name": "Two-factor turned on", "description": "An authenticator app was added to the account."}, {"id": "two_factor_disabled", "channel": "email", "name": "Two-factor turned off", "description": "The account's authenticator app was removed."}, {"id": "security_notice", "channel": "email", "name": "Security alert", "description": "A security change on an account or an organization: a new passkey, a recovery, a break-glass sign-in, a paused SSO link."}, {"id": "account_deletion_code", "channel": "email", "name": "Account deletion code", "description": "The code that confirms deleting an account."}, {"id": "erasure_notice", "channel": "email", "name": "Inactive account notice", "description": "48 hours before an account unused for a long time is erased."}, {"id": "account_link_code", "channel": "email", "name": "Account link code", "description": "The code that links an account to an organization's single sign-on."}, {"id": "setup_link_invite", "channel": "email", "name": "SSO setup invitation", "description": "A link for an organization's IT contact to set up single sign-on."}, {"id": "setup_link_code", "channel": "email", "name": "SSO setup code", "description": "The code that opens an SSO setup link."}, {"id": "sso_change_requested", "channel": "email", "name": "SSO change approval", "description": "An organization owner is asked to approve a change to single sign-on."}, {"id": "sso_certificate_expiring", "channel": "email", "name": "SSO certificate expiry", "description": "An organization's single sign-on certificate runs out soon, or has."}, {"id": "sms_code", "channel": "sms", "name": "SMS code", "description": "A one-time code to sign in, sign up, verify a phone number, reset a password, recover an account, confirm a sensitive change or delete an account."}],
}

export const consoleRoutes = [
  // The roles and what each may do (Wave 2 leftovers, console team roles): the minimums mirror the server's route table.
  ['GET', /^\/admin\/console-roles$/, () => ok({
    roles: [
      { role: 'read_only', label: 'Read-only', rank: 1 }, { role: 'support', label: 'Console support', rank: 2 },
      { role: 'admin', label: 'Admin', rank: 3 }, { role: 'super_admin', label: 'Owner', rank: 4 },
    ],
    capabilities: {
      'stats.read': 'read_only', 'analytics.read': 'read_only', 'users.read': 'support', 'organizations.list': 'support',
      'organizations.read': 'admin', 'clients.read': 'read_only', 'audit.read': 'support', 'security_events.read': 'support',
      'sessions.read': 'support', 'webhooks.read': 'read_only', 'providers.read': 'read_only', 'secrets.read': 'read_only',
      'signing_keys.read': 'read_only', 'management_keys.read': 'super_admin', 'authz.read': 'admin', 'authz.repair': 'admin', 'developer_scopes.read': 'read_only', 'access_catalog.read': 'read_only', 'access_catalog.write': 'admin', 'settings.read': 'read_only', 'log_streams.read': 'admin',
      'users.unlock': 'support', 'users.sessions_revoke': 'support', 'users.password_reset': 'support',
      'users.verification_email': 'support', 'users.invite': 'support', 'users.status': 'admin', 'users.contact': 'admin',
      'users.metadata': 'admin', 'users.mfa_remove': 'admin', 'users.export': 'admin', 'users.role': 'super_admin',
      'users.delete': 'super_admin', 'users.impersonate': 'super_admin', 'audit.export': 'admin',
      'signing_keys.rotate': 'super_admin', 'log_streams.write': 'super_admin', 'messaging.read': 'admin', 'messaging.write': 'admin', 'branding.read': 'admin', 'branding.write': 'admin',
    },
  })],
  ['GET', /^\/admin\/users$/, () => ok({ users: users.slice(0, 20), total: users.length, limit: 20, offset: 0 })],
  // Users, end to end (Wave 2): detail with suspension and invitation, metadata, factors and the per-user feeds.
  ['GET', /^\/admin\/users\/export$/, () => ({ status: 200, body: 'id,email\r\n' })],
  ['POST', /^\/admin\/users$/, () => ({ status: 201, body: { user: userDetail(users[0]), delivery: { channel: 'email', sent: true, reason: null } } })],
  ['GET', /^\/admin\/users\/([^/]+)\/metadata$/, () => ok({
    public_metadata: { plan: 'business', beta_features: ['new-dashboard'] }, private_metadata: { support_note: 'Migrated from the legacy user directory', risk_review: 'cleared 2026-09-14' },
    updated_at: ago(60 * 30), updated_by: 'u-cx-1', max_public_bytes: 1024, max_private_bytes: 4096,
  })],
  ['GET', /^\/admin\/users\/([^/]+)\/mfa$/, () => ok({
    totp_enabled: true, backup_codes_remaining: 7,
    passkeys: [{ id: 'pk-1', name: 'MacBook Touch ID', platform: 'platform', created_at: ago(60 * 24 * 40), last_used_at: ago(60 * 5) }, { id: 'pk-2', name: 'YubiKey 5C', platform: 'cross-platform', created_at: ago(60 * 24 * 90), last_used_at: null }],
  })],
  ['GET', /^\/admin\/users\/([^/]+)\/devices$/, () => ok({ devices: [
    { id: 'td-1', device_name: 'MacBook Pro 14"', browser: 'Chrome', os: 'macOS 16', ip_address: '203.0.113.4', trusted_at: ago(60 * 24 * 6), last_used: ago(60 * 3), expires_at: ahead(60 * 24 * 24) },
    { id: 'td-2', device_name: 'Pixel 9', browser: 'Chrome', os: 'Android 16', ip_address: '2001:db8:5:1::7a', trusted_at: ago(60 * 24 * 20), last_used: ago(60 * 24 * 2), expires_at: ahead(60 * 24 * 10) },
  ] })],
  ['GET', /^\/admin\/users\/([^/]+)\/identities$/, (m) => { const u = users.find((x) => x.id === m[1]) ?? users[0]; return ok({ identities: [
    { kind: 'email', identifier: u.email, name: null, verified: u.email_verified, primary: true, added_at: u.created_at },
    ...(u.phone ? [{ kind: 'phone', identifier: u.phone, name: null, verified: true, primary: true, added_at: u.created_at }] : []),
    { kind: 'google', identifier: u.email, name: u.name, verified: null, primary: false, added_at: ago(60 * 24 * 12) },
    { kind: 'microsoft-work', identifier: `${u.id}@acme.example`, name: u.name, verified: null, primary: false, added_at: ago(60 * 24 * 3) },
  ] }) }],
  ['GET', /^\/admin\/users\/([^/]+)\/login-history$/, () => ok({ attempts: Array.from({ length: 12 }, (_, i) => ({
    id: `la-${i + 1}`, success: i % 4 !== 2, failure_reason: i % 4 === 2 ? ['invalid_credentials', 'two_factor_failed', 'rate_limited'][i % 3] : null,
    login_method: ['password', 'phone_otp', 'passkey', 'email_otp'][i % 4], two_factor_used: i % 5 === 0 ? 'totp' : null,
    ip_address: i % 6 === 5 ? '2001:db8:5:1::7a' : `203.0.113.${4 + i}`, country: ['Portugal', 'Canada', 'Germany'][i % 3], city: ['Lisbon', 'Toronto', 'Berlin'][i % 3],
    client_id: 'acme-web', app_source: i % 2 ? 'acme-mobile' : 'acme-web', user_agent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X)', timestamp: ago(40 + i * 330),
  })), next_before: ago(40 + 12 * 330) })],
  ['GET', /^\/admin\/users\/([^/]+)\/memberships$/, () => ok({ memberships: [
    { organization_id: 'o-cx-1', name: 'Northwind Traders', slug: 'northwind', kind: 'organization', organization_status: 'active', status: 'active', roles: ['owner'], joined_at: ago(60 * 24 * 80) },
    { organization_id: 'o-cx-2', name: 'Acme Corporation', slug: 'acme', kind: 'organization', organization_status: 'active', status: 'active', roles: ['admin', 'member'], joined_at: ago(60 * 24 * 30) },
    { organization_id: 'o-cx-5', name: 'Umbrella Studio and Creative Production Collective', slug: 'umbrella-studio', kind: 'department', organization_status: 'active', status: 'invited', roles: [], joined_at: ago(60 * 24 * 2) },
  ] })],
  ['GET', /^\/admin\/users\/([^/]+)$/, (m) => ok(userDetail(users.find((u) => u.id === m[1]) ?? users[0]))],
  ['GET', /^\/admin\/sessions$/, () => ok({ sessions: adminSessions.slice(0, 25), total: 143 })],
  ['GET', /^\/admin\/security\/events$/, () => ok({ events: securityEvents, total: 312 })],
  ['GET', /^\/admin\/organizations$/, (_m, { search }) => {
    const status = new URLSearchParams(search ?? '').get('status') ?? 'live'
    const rows = organizations.filter((o) => (status === 'all' ? true : (o.status === 'archived') === (status === 'archived')))
    return ok({ organizations: rows.slice(0, 25), total: rows.length })
  }],
  // GET /admin/environment (handlers/environment.rs): a development deployment with no PEER_CONSOLE_URL, so the top bar
  // shows the DEV badge and no link across.
  ['GET', /^\/admin\/environment$/, () => ok({ name: 'development', issuer: 'https://id.example.com', version: '0.14.2', peer: null })],
  ['POST', /^\/admin\/organizations\/([^/]+)\/restore$/, (m) => ok({ id: m[1], status: 'active' })],
  ['GET', /^\/admin\/audit\/events$/, () => ok({ events: auditEvents, next_cursor: 'cursor-2' })],
  ['GET', /^\/admin\/impersonation-logs$/, () => ok({ logs: impersonation })],
  ['GET', /^\/admin\/webhooks\/events$/, () => ok(['user.created', 'login.failed', 'user.suspended', 'org.member.added'].map((event) => ({ event, description: `Sent when ${event.replace('.', ' ')}` })))],
  ['GET', /^\/admin\/webhooks\/([^/]+)\/deliveries$/, () => ok({ deliveries, next_cursor: null })],
  ['GET', /^\/admin\/webhooks$/, () => ok(hooks)],
  ['GET', /^\/admin\/upstream-providers$/, () => ok([
    { id: 'microsoft-work', display_name: 'Microsoft work account', kind: 'oidc', issuer: 'https://login.microsoftonline.com/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/v2.0', client_id: '3f7a9c12-aaaa-bbbb-cccc-123456789abc', client_secret_ref: 'UPSTREAM_SECRET_MICROSOFT', client_secret_configured: true, scopes: ['openid', 'profile', 'email'], use_pkce: true, auto_link: false, auto_onboarding: true, trust_email: true, allowed_domains: ['acme.example'], enabled: true, redirect_uri: 'https://id.example.com/upstream/microsoft-work/callback', created_at: ago(60 * 24 * 60), updated_at: ago(60 * 24 * 4) },
    { id: 'okta-labs', display_name: 'Okta (labs)', kind: 'oidc', issuer: 'https://labs.okta.example', client_id: 'okta-client', client_secret_ref: null, client_secret_configured: false, scopes: ['openid', 'email'], use_pkce: true, auto_link: true, auto_onboarding: false, trust_email: false, allowed_domains: null, enabled: false, redirect_uri: 'https://id.example.com/upstream/okta-labs/callback', created_at: ago(60 * 24 * 20), updated_at: ago(60 * 24 * 20) },
  ])],
  ['GET', /^\/admin\/secrets\/status$/, () => ok({
    enabled: true, active_kid: 'k2026-10', kids: ['k2026-10', 'k2026-04'],
    stores: [
      { store: 'users.totp_secret', total: 2870, plaintext: 0, other_kid: 12 },
      { store: 'users.backup_codes', total: 1904, plaintext: 0, other_kid: 0 },
      { store: 'webhooks.secret', total: 2, plaintext: 0, other_kid: 0 },
      { store: 'organizations.sso_config', total: 7, plaintext: 1, other_kid: 0 },
    ],
    stragglers: 13, safe_to_drop_old_keys: false,
    key_versions: [{ kid: 'k2026-10', activated_at: ago(60 * 24 * 12), retired_at: null }, { kid: 'k2026-04', activated_at: ago(60 * 24 * 200), retired_at: ago(60 * 24 * 12) }],
  })],
  // Permissions sync: the OpenFGA mirror (the latest run is a report-only check with deletes).
  ['GET', /^\/admin\/authz\/outbox$/, () => ok({
    configured: true, pending: 3, processing: 0, failed: 2, writer_enabled: false, reconcile_apply: false,
    reconcile: {
      last: { id: 12, trigger: 'admin', mode: 'dry_run', started_at: ago(42), finished_at: ago(41), keys_checked: 2870, keys_drifted: 44, tuples_to_write: 6, tuples_to_delete: 41, error: null },
      last_unclean_at: ago(41), first_run_at: ago(60 * 24 * 2),
    },
    failed_rows: [
      { id: 31, kind: 'membership', organization_id: '0b6c5f7a-1111-4222-8333-444455556666', user_id: '9d8e7f6a-1111-4222-8333-444455556666', attempts: 5, last_error: 'openfga write: connection refused', last_attempt_at: ago(180) },
      { id: 30, kind: 'global_roles', organization_id: null, user_id: '5c4b3a29-1111-4222-8333-444455556666', attempts: 5, last_error: 'openfga write: connection refused', last_attempt_at: ago(181) },
    ],
  })],
  ['GET', /^\/admin\/authz\/reconcile\/runs\/[^/]+$/, () => ok({
    run: { id: 12, trigger: 'admin', mode: 'dry_run', started_at: ago(42), finished_at: ago(41), keys_checked: 2870, keys_drifted: 44, tuples_to_write: 6, tuples_to_delete: 41, error: null },
    groups: [
      { relation: 'role#assignee', would_write: 0, would_delete: 37 },
      { relation: 'organization#member', would_write: 0, would_delete: 4 },
      { relation: 'organization#owner', would_write: 4, would_delete: 0 },
      { relation: 'organization#parent', would_write: 2, would_delete: 0 },
    ],
    detail: { key_cap: 500, truncated: false, tuples: [
      { key_kind: 'global_roles', organization_id: null, user_id: '9d8e7f6a-1111-4222-8333-444455556666', action: 'delete', relation: 'assignee', object: 'role:auditor', user: 'user:9d8e7f6a-1111-4222-8333-444455556666' },
      { key_kind: 'membership', organization_id: '0b6c5f7a-1111-4222-8333-444455556666', user_id: '5c4b3a29-1111-4222-8333-444455556666', action: 'delete', relation: 'member', object: 'organization:0b6c5f7a-1111-4222-8333-444455556666', user: 'user:5c4b3a29-1111-4222-8333-444455556666' },
      { key_kind: 'membership', organization_id: '0b6c5f7a-1111-4222-8333-444455556666', user_id: '9d8e7f6a-1111-4222-8333-444455556666', action: 'write', relation: 'owner', object: 'organization:0b6c5f7a-1111-4222-8333-444455556666', user: 'user:9d8e7f6a-1111-4222-8333-444455556666' },
    ] },
  })],
  ['GET', /^\/admin\/developer-scopes$/, () => ok({ scopes: [
    { name: 'events:read', description: "Read the organization's event feed", created_by: null, created_at: ago(60 * 24 * 3), retired_at: null },
    { name: 'org:members:read', description: "Read the organization's members", created_by: null, created_at: ago(60 * 24 * 3), retired_at: null },
    { name: 'billing:read', description: 'Read invoices', created_by: 'u-cx-1', created_at: ago(60 * 24 * 2), retired_at: ago(60 * 24) },
  ] })],
  ['GET', /^\/admin\/global-roles$/, () => ok({ roles: [
    { name: 'admin', display_name: 'Admin', description: 'Platform administrator', built_in: true, holders: 2, created_at: ago(60 * 24 * 30) },
    { name: 'reviewer', display_name: 'Reviewer', description: 'Reviews submitted content', built_in: false, holders: 14, created_at: ago(60 * 24 * 3) },
  ] })],
  ['GET', /^\/admin\/organization-roles$/, () => ok({ roles: [
    { name: 'owner', display_name: 'Owner', description: 'Full control of the organization, billing included', built_in: true, scopes: ['org:billing:write', 'org:credentials:write', 'org:members:read', 'org:members:write', 'org:settings:write'], holders: 31, created_at: ago(60 * 24 * 30) },
    { name: 'admin', display_name: 'Admin', description: 'Manage members, settings and credentials; no billing', built_in: true, scopes: ['org:credentials:write', 'org:members:read', 'org:members:write', 'org:settings:write'], holders: 12, created_at: ago(60 * 24 * 30) },
    { name: 'member', display_name: 'Member', description: "See the organization's members", built_in: true, scopes: ['org:members:read'], holders: 208, created_at: ago(60 * 24 * 30) },
    { name: 'editor', display_name: 'Editor', description: 'Edits projects', built_in: false, scopes: ['org:members:read', 'projects:write'], holders: 0, created_at: ago(60 * 24 * 2) },
  ] })],
  ['GET', /^\/admin\/organization-scopes$/, () => ok({ scopes: [
    { name: 'org:billing:write', description: 'Manage billing and payment details', built_in: true, roles: ['owner'], custom_roles: 0, created_at: ago(60 * 24 * 30) },
    { name: 'org:credentials:write', description: 'Create API keys and machine apps', built_in: true, roles: ['admin', 'owner'], custom_roles: 1, created_at: ago(60 * 24 * 30) },
    { name: 'org:members:read', description: "See the organization's members and their roles", built_in: true, roles: ['admin', 'editor', 'member', 'owner'], custom_roles: 3, created_at: ago(60 * 24 * 30) },
    { name: 'org:members:write', description: 'Invite members, change member roles, remove members', built_in: true, roles: ['admin', 'owner'], custom_roles: 0, created_at: ago(60 * 24 * 30) },
    { name: 'org:settings:write', description: 'Change organization settings', built_in: true, roles: ['admin', 'owner'], custom_roles: 0, created_at: ago(60 * 24 * 30) },
    { name: 'projects:write', description: 'Edit projects', built_in: false, roles: ['editor'], custom_roles: 2, created_at: ago(60 * 24 * 2) },
  ] })],
  ['GET', /^\/admin\/management-keys$/, () => ok({
    keys: [
      { id: 'Qm9vdHN0cmFwS2V5SWQxMg', display: 'lsa_dev_Qm9vdH…x7Pq', name: 'Terraform', scopes: ['admin:clients', 'admin:branding'], status: 'active', created_by: 'u1', created_at: ago(60 * 24 * 12), expires_at: ago(-60 * 24 * 78), last_used_at: ago(42), revoked_at: null, revoked_by: null },
      { id: 'TmlnaHRseVVzZXJTeW5jMDE', display: 'lsa_dev_TmlnaH…c0aZ', name: 'Nightly user sync', scopes: ['admin:users'], status: 'active', created_by: 'u1', created_at: ago(60 * 24 * 40), expires_at: ago(-60 * 24 * 140), last_used_at: null, revoked_at: null, revoked_by: null },
      { id: 'T2xkQ0lLZXkwMDAwMDAwMDA', display: 'lsa_dev_T2xkQ0…9fLm', name: 'Old CI', scopes: ['admin:read'], status: 'revoked', created_by: 'u1', created_at: ago(60 * 24 * 200), expires_at: ago(-60 * 24 * 10), last_used_at: ago(60 * 24 * 60), revoked_at: ago(60 * 24 * 30), revoked_by: 'u1' },
    ],
    scopes: [
      { scope: 'admin:read', description: 'Read configuration and aggregates (what the Read-only console role sees; no person-level data)' },
      { scope: 'admin:users', description: 'Users: read, create, invite, unlock, suspend, metadata, sign out everywhere' },
      { scope: 'admin:clients', description: 'Applications: create, change, delete, rotate secrets, token templates' },
      { scope: 'admin:organizations', description: 'Organizations: read, metadata, the MFA requirement' },
      { scope: 'admin:branding', description: "Branding: the deployment's and each app's, and brand assets" },
      { scope: 'admin:messaging', description: 'Email and SMS providers' },
      { scope: 'admin:settings', description: 'Settings: sign-in experience, webhooks, upstream providers, developer scopes, roles and scopes catalogue, retention' },
    ],
  })],
  ['GET', /^\/admin\/signing-keys$/, () => ok({
    keys: [
      { kid: 'cef5802eda51f8ff', status: 'active', age_days: 203, created_at: ago(60 * 24 * 203), created_by: null, activate_at: null, activated_at: ago(60 * 24 * 203), retired_at: null, verify_until: null, revoked_at: null, revoked_reason: null },
      { kid: '6da0f04728391e99', status: 'retired', age_days: 400, created_at: ago(60 * 24 * 400), created_by: null, activate_at: null, activated_at: ago(60 * 24 * 399), retired_at: ago(60 * 24 * 203), verify_until: ago(60 * 24 * 203 - 30), revoked_at: null, revoked_reason: null },
      { kid: 'aa11bb22cc33dd44', status: 'revoked', age_days: 90, created_at: ago(60 * 24 * 90), created_by: null, activate_at: null, activated_at: null, retired_at: null, verify_until: null, revoked_at: ago(60 * 24 * 80), revoked_reason: 'Key was in a leaked backup', },
    ],
    rotation_available: true, revoke_enabled: true, age_warning_days: 180, activation_delay_secs: 1800,
  })],
  ['GET', /^\/admin\/clients\/[^/]+\/jwt-template$/, () => ok({
    client_id: 'acme-web', version: 2, updated_by: null, updated_at: ago(60 * 24 * 3),
    template: { claims: {
      department: { from: 'user.public_metadata.department', default: 'general' },
      plan: { from: 'org.public_metadata.plan' },
      tier: { literal: 'gold' },
    } },
    limits: { max_claims: 16, max_document_bytes: 4096, max_literal_chars: 128, max_resolved_bytes: 256, max_custom_bytes: 1024 },
  })],
  // Email and SMS (/admin/messaging): email saved in the console (Resend, one failure after a success), SMS from the environment.
  ['GET', /^\/admin\/messaging$/, () => ok(messaging)],
  ['GET', /^\/admin\/log-streams$/, () => ok({
    streams: [
      { id: 'b1a2c3d4-0000-4000-8000-000000000001', kind: 'datadog', name: 'Datadog EU', endpoint: 'datadoghq.eu', endpoint_has_query: false, settings: {}, key_prefixes: [], status: 'active', cursor_timestamp: ago(1), next_attempt_at: ago(0), consecutive_failures: 0, last_success_at: ago(1), last_error: null, created_by: 'u1', created_at: ago(60 * 24 * 3), updated_at: ago(1) },
      { id: 'b1a2c3d4-0000-4000-8000-000000000002', kind: 'splunk_hec', name: 'Splunk audit', endpoint: 'https://splunk.example.org:8088/', endpoint_has_query: true, settings: { index: 'audit', sourcetype: 'lullaby:audit' }, key_prefixes: ['User.', 'Organization.Sso'], status: 'failing', cursor_timestamp: ago(40), next_attempt_at: ago(-4), consecutive_failures: 7, last_success_at: ago(40), last_error: 'HTTP 503', created_by: 'u1', created_at: ago(60 * 24 * 2), updated_at: ago(2) },
      { id: 'b1a2c3d4-0000-4000-8000-000000000003', kind: 'https', name: 'SIEM webhook', endpoint: 'https://siem.example.org/ingest', endpoint_has_query: false, settings: {}, key_prefixes: [], status: 'disabled', cursor_timestamp: ago(60 * 24), next_attempt_at: ago(60 * 24), consecutive_failures: 0, last_success_at: null, last_error: null, created_by: 'u1', created_at: ago(60 * 24), updated_at: ago(60 * 24) },
    ],
  })],
  ['GET', /^\/admin\/sign-in-experience$/, () => ok(signInExperience)],
  ['GET', /^\/admin\/retention$/, () => ok({ min_log_retention_days: 90, policies: [
    { data_class: 'login_history', retain_days: 365, legal_basis: 'Security monitoring', updated_at: ago(60 * 24 * 30), minimum_days: 90 },
    { data_class: 'audit_log', retain_days: 0, legal_basis: 'Accountability', updated_at: ago(60 * 24 * 30), minimum_days: null },
  ] })],
  ['GET', /^\/admin\/ldap\/config$/, () => ok({
    enabled: true, url: 'ldaps://dc01.corp.acme.example:636', base_dn: 'DC=corp,DC=acme,DC=example', bind_dn: 'CN=svc-lullaby,OU=Service Accounts,DC=corp,DC=acme,DC=example',
    user_search_base: 'OU=Staff,DC=corp,DC=acme,DC=example', user_search_filter: '(&(objectClass=user)(sAMAccountName={username}))', attr_email: 'mail', attr_display_name: 'displayName',
    group_search_base: 'OU=Groups,DC=corp,DC=acme,DC=example', group_search_filter: '(member={dn})', attr_group_name: 'cn',
    role_mappings: { 'CN=Identity Admins,OU=Groups,DC=corp,DC=acme,DC=example': 'admin', 'CN=All Staff,OU=Groups,DC=corp,DC=acme,DC=example': 'user' }, danger_accept_invalid_certs: false,
  })],
  ['GET', /^\/admin\/ldap\/status$/, () => ok({ connected: true, last_sync: ago(12), user_count: 1840, group_count: 36, error: null })],
  ['GET', /^\/groups$/, () => ok(['Platform admins', 'Support', 'Engineers', 'Designers', 'Security reviewers', 'Interns (read only)'].map((name, i) => ({ id: `g-cx-${i + 1}`, name, description: i % 2 === 0 ? 'Can open the console and read every user record for support' : null, created_at: ago(60 * 24 * (20 + i * 15)) })))],
  ['GET', /^\/groups\/([^/]+)\/members$/, () => ok(users.slice(0, 4).map((u, i) => ({ id: `gm-${i}`, group_id: 'g-cx-1', user_id: u.id, role: i === 0 ? 'owner' : 'member', joined_at: ago(60 * 24 * (3 + i)) })))],
  ['GET', /^\/clients$/, () => ok(clients)],
  // Organizations, end to end (Wave 2): the platform admin view of one organization.
  ['GET', /^\/admin\/organizations\/([^/]+)$/, (m) => {
    const o = organizations.find((x) => x.id === m[1]) ?? organizations[0]
    return ok({
      id: o.id, name: o.name, slug: o.slug, kind: o.kind, status: o.status, ...(o.archived_at ? { archived_at: o.archived_at } : {}), parent_id: null, created_at: o.created_at, updated_at: ago(60 * 24 * 3),
      is_mfa_required: false, has_sso: o.has_sso, owner: { user_id: users[3].id, name: users[3].name, email: users[3].email },
      member_count: o.member_count, pending_invitations: 2,
      public_metadata: { plan: 'business', region: 'eu-west' },
      private_metadata: { crm_id: 'HS-48213', account_manager: 'asha', renewal: '2027-03-01' },
    })
  }],
  ['GET', /^\/organizations\/([^/]+)\/members$/, () => ok(orgMembers)],
  // GET /organizations/:org_id/sso/draft (handlers/sso_draft.rs get_draft): no draft open, the server's answer then.
  ['GET', /^\/organizations\/([^/]+)\/sso\/draft$/, () => ok({ draft: null })],
  ['GET', /^\/organizations\/([^/]+)\/sso$/, () => ok({ type: 'oidc', enabled: true, issuer: 'https://login.example.com', client_id: 'lullaby-sso', secret_set: true, scopes: ['openid', 'profile', 'email'], claim_mapping: { email: 'email', name: 'name', picture: 'picture', groups: 'groups' }, callback_url: 'https://id.example.com/sso/oidc/northwind/callback', discovery: 'document' })],
  ['GET', /^\/organizations\/([^/]+)\/domains$/, () => ok([
    { id: 'd1', domain: 'northwind.example', verified: true, verified_at: ago(60 * 24 * 30), verification_method: 'dns_text', verification_token: 'tok-1', instructions: '', created_at: ago(60 * 24 * 40) },
    { id: 'd2', domain: 'northwind-staff.example', verified: false, verification_method: 'dns_text', verification_token: 'lullaby-verify-9f3a7c', instructions: '', created_at: ago(60 * 24) },
  ])],
  ['GET', /^\/organizations\/([^/]+)$/, (m) => { const o = organizations.find((x) => x.id === m[1]) ?? organizations[0]; return ok({ ...o, is_mfa_required: false }) }],
]
