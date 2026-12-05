// Mock data for the screenshot harness. Shapes follow src/lib/api.ts. There is no backend: every API call a page
// makes is answered from here. Add a fixture when a page you migrate asks for something this file lacks (the
// harness prints every unmocked request at the end).
import { VISUAL_NOW } from './clock.mjs'
const now = VISUAL_NOW
const ago = (mins) => new Date(now - mins * 60_000).toISOString()

export const ADMIN_TOKEN = 'mock-admin'
export const MEMBER_TOKEN = 'mock-member'
export const SUPPORT_TOKEN = 'mock-support'
export const READ_ONLY_TOKEN = 'mock-read-only'

export const profiles = {
  [ADMIN_TOKEN]: {
    id: 'u-admin-1',
    email: 'asha@example.com',
    email_verified: true,
    name: 'Asha Verma',
    avatar_url: null,
    created_at: ago(60 * 24 * 400),
    phone: '+442079460011',
    phone_verified: true,
    password_set: true,
    has_totp: true,
    has_passkeys: true,
    passkey_count: 2,
    recovery_email: 'asha.recovery@example.org',
    recovery_email_verified: true,
    role: 'superadmin',
    tenants: [],
    tenants_truncated: false,
    active_org: null,
  },
  [SUPPORT_TOKEN]: {
    id: 'u-support-1',
    email: 'sofia.lindqvist@example.com',
    email_verified: true,
    name: 'Sofia Lindqvist',
    avatar_url: null,
    created_at: ago(60 * 24 * 120),
    phone: '+61491570156',
    phone_verified: true,
    password_set: true,
    has_totp: true,
    has_passkeys: true,
    passkey_count: 1,
    recovery_email: null,
    recovery_email_verified: false,
    role: 'support',
    tenants: [],
    tenants_truncated: false,
    active_org: null,
  },
  [READ_ONLY_TOKEN]: {
    id: 'u-readonly-1',
    email: 'kenji.mori@example.com',
    email_verified: true,
    name: 'Kenji Mori',
    avatar_url: null,
    created_at: ago(60 * 24 * 60),
    phone: '+14155550144',
    phone_verified: true,
    password_set: true,
    has_totp: true,
    has_passkeys: false,
    passkey_count: 0,
    recovery_email: null,
    recovery_email_verified: false,
    role: 'read_only',
    tenants: [],
    tenants_truncated: false,
    active_org: null,
  },
  [MEMBER_TOKEN]: {
    id: 'u-member-1',
    email: 'daniel.okafor@example.com',
    email_verified: true,
    name: 'Daniel Okafor',
    avatar_url: null,
    created_at: ago(60 * 24 * 90),
    phone: '+14155550111',
    phone_verified: true,
    password_set: false,
    has_totp: false,
    has_passkeys: false,
    passkey_count: 0,
    recovery_email: null,
    recovery_email_verified: false,
    role: 'user',
    tenants: [],
    tenants_truncated: false,
    active_org: null,
  },
}

export const enhancedStats = {
  total_users: 18432,
  active_users: 17910,
  suspended_users: 41,
  phone_users: 16208,
  verified_emails: 9120,
  admins: 7,
  active_sessions: 2144,
  users_with_2fa: 5230,
  users_with_totp: 2870,
  users_with_passkeys: 3110,
  mfa_adoption_rate: 28.4,
  logins_today: 3876,
  failed_logins_today: 112,
  registrations_today: 164,
  registrations_this_week: 1043,
  registrations_this_month: 4310,
  total_apps: 9,
  total_orgs: 37,
  total_groups: 12,
  top_browsers: [
    { name: 'Chrome', count: 1480 },
    { name: 'Safari', count: 1102 },
    { name: 'Samsung Internet', count: 402 },
    { name: 'Firefox', count: 96 },
  ],
}

export const securityEvents = [
  { id: 'e1', user_id: 'u-1', user_email: 'maria.gonzalez@example.com', action: 'login_failed', ip_address: '203.0.113.4', details: 'Wrong password', severity: 'warning', timestamp: ago(4) },
  { id: 'e2', user_id: 'u-2', user_email: 'lucas.martin@acme.example', action: 'mfa_enabled', ip_address: '198.51.100.19', details: 'TOTP enrolled', severity: 'info', timestamp: ago(21) },
  { id: 'e3', user_id: 'u-3', user_email: 'priya.shah@example.org', action: 'account_locked', ip_address: '203.0.113.200', details: '5 failed attempts', severity: 'critical', timestamp: ago(55) },
  { id: 'e4', user_id: 'u-4', user_email: 'liam.brennan@example.com', action: 'password_changed', ip_address: '198.51.100.7', details: null, severity: 'info', timestamp: ago(130) },
  { id: 'e5', user_id: 'u-5', user_email: 'amara.nwosu@example.com', action: 'new_device', ip_address: '2001:db8:5:1::7', details: 'Pixel 9, Android', severity: 'info', timestamp: ago(300) },
]

/** GET /health/detailed: the server's own status, not a person's. */
export const serverHealth = {
  status: 'healthy',
  version: '0.14.2',
  uptime_secs: 60 * 60 * 24 * 9 + 3600 * 5,
  components: { database: { status: 'up', latency_ms: 3 }, cache: { status: 'up', latency_ms: 1 } },
}

const adminUsers = [
  ['Maria Gonzalez', 'maria.gonzalez@example.com', 'active', 'user', true],
  ['Lucas Martin', 'lucas.martin@acme.example', 'active', 'admin', true],
  ['Priya Shah', 'priya.shah@example.org', 'suspended', 'user', false],
  ['Liam Brennan', 'liam.brennan@example.com', 'active', 'user', false],
  ['Amara Nwosu', 'amara.nwosu@example.com', 'active', 'user', true],
].map(([name, email, status, role, has_2fa], i) => ({
  id: `u-${i + 1}`,
  email,
  email_verified: true,
  name,
  phone: `+1415555${String(150 + i).padStart(4, '0')}`,
  status,
  role,
  created_at: ago(60 * 24 * (30 + i * 40)),
  last_login_at: ago(30 + i * 90),
  has_2fa,
  failed_login_attempts: i === 2 ? 5 : 0,
}))
export const users = adminUsers

export const adminSessions = adminUsers.slice(0, 4).map((u, i) => ({
  id: `s-${i + 1}`,
  user_id: u.id,
  user_email: u.email,
  user_agent: 'Mozilla/5.0',
  ip_address: `203.0.113.${i + 4}`,
  device_name: ['iPhone 16', 'MacBook Pro', 'Pixel 9', 'Windows PC'][i],
  device_type: ['mobile', 'desktop', 'mobile', 'desktop'][i],
  os: ['iOS 19', 'macOS 16', 'Android 16', 'Windows 11'][i],
  browser: ['Safari', 'Chrome', 'Chrome', 'Edge'][i],
  country: ['Portugal', 'Canada', 'Germany', 'Australia'][i],
  city: ['Lisbon', 'Toronto', 'Berlin', 'Sydney'][i],
  created_at: ago(120 + i * 40),
  expires_at: new Date(now + 3600_000 * 24 * 6).toISOString(),
}))

export const mySessions = [
  { id: 'ms-1', app_source: 'acme-web', device_name: 'This browser', device_type: 'desktop', os: 'macOS', browser: 'Safari', ip_address: '203.0.113.4', location: 'Lisbon, Portugal', created_at: ago(30), last_used: ago(1), is_current: true },
  { id: 'ms-2', app_source: 'acme-mobile', device_name: 'iPhone 16', device_type: 'mobile', os: 'iOS 19', browser: 'Acme app', ip_address: '198.51.100.9', location: 'Toronto, Canada', created_at: ago(60 * 24 * 3), last_used: ago(300), is_current: false },
]

export const organizations = [
  { id: 'o-1', name: 'Northwind Traders', slug: 'northwind', kind: 'organization', member_count: 14, has_sso: false, domains: ['northwind.example'], created_at: ago(60 * 24 * 200) },
  { id: 'o-2', name: 'Acme Corporation', slug: 'acme', kind: 'organization', member_count: 220, has_sso: true, domains: ['acme.example'], created_at: ago(60 * 24 * 320) },
]

export const groups = [
  { id: 'g-1', name: 'Platform admins', description: 'Can open the console', created_at: ago(60 * 24 * 100) },
  { id: 'g-2', name: 'Support', description: 'Read-only on users', created_at: ago(60 * 24 * 60) },
]

export const clients = [
  { client_id: 'acme-web', name: 'Acme Web', redirect_uris: ['https://acme.example/cb'], scopes: ['openid', 'profile', 'email', 'phone'], client_type: 'public', first_party: true, created_at: ago(60 * 24 * 300) },
  { client_id: 'analytics-dashboard', name: 'Analytics', redirect_uris: ['https://analytics.example.com/cb'], scopes: ['openid', 'profile', 'email'], client_type: 'confidential', first_party: true, created_at: ago(60 * 24 * 250) },
]

export const webhooks = [
  { id: 'w-1', url: 'https://hooks.example.com/auth', events: ['user.created', 'login.failed'], enabled: true, created_at: ago(60 * 24 * 40) },
]

export const loginHistory = [
  { id: 'l-1', ip_address: '203.0.113.4', user_agent: 'Safari', device_name: 'MacBook', location: 'Lisbon, Portugal', method: 'otp', success: true, created_at: ago(30) },
  { id: 'l-2', ip_address: '198.51.100.9', user_agent: 'Acme app', device_name: 'iPhone 16', location: 'Toronto, Canada', method: 'passkey', success: true, created_at: ago(60 * 26) },
  { id: 'l-3', ip_address: '203.0.113.200', user_agent: 'Chrome', device_name: 'Windows PC', location: 'Unknown', method: 'password', success: false, failure_reason: 'Wrong password', created_at: ago(60 * 50) },
]

export const credentials = [
  { id: 'c-1', credential_type: 'phone', identifier: '+442079460011', is_verified: true, is_primary: true, created_at: ago(60 * 24 * 400) },
  { id: 'c-2', credential_type: 'email', identifier: 'asha@example.com', is_verified: true, is_primary: false, created_at: ago(60 * 24 * 390) },
]
