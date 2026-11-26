// Mock data for the screenshot harness. Shapes follow src/lib/api.ts. There is no backend: every API call a page
// makes is answered from here. Add a fixture when a page you migrate asks for something this file lacks (the
// harness prints every unmocked request at the end).
const now = Date.now()
const ago = (mins) => new Date(now - mins * 60_000).toISOString()

export const ADMIN_TOKEN = 'mock-admin'
export const PATIENT_TOKEN = 'mock-patient'
export const SUPPORT_TOKEN = 'mock-support'
export const READ_ONLY_TOKEN = 'mock-read-only'

export const profiles = {
  [ADMIN_TOKEN]: {
    id: 'u-admin-1',
    email: 'asha.verma@treatoapp.com',
    email_verified: true,
    name: 'Asha Verma',
    avatar_url: null,
    created_at: ago(60 * 24 * 400),
    phone: '+919876500011',
    phone_verified: true,
    password_set: true,
    has_totp: true,
    has_passkeys: true,
    passkey_count: 2,
    recovery_email: 'asha.recovery@example.com',
    recovery_email_verified: true,
    role: 'superadmin',
    tenants: [],
    tenants_truncated: false,
    active_org: null,
  },
  [SUPPORT_TOKEN]: {
    id: 'u-support-1',
    email: 'meera.rao@treatoapp.com',
    email_verified: true,
    name: 'Meera Rao',
    avatar_url: null,
    created_at: ago(60 * 24 * 120),
    phone: '+919876500033',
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
    email: 'kiran.nair@treatoapp.com',
    email_verified: true,
    name: 'Kiran Nair',
    avatar_url: null,
    created_at: ago(60 * 24 * 60),
    phone: '+919876500044',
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
  [PATIENT_TOKEN]: {
    id: 'u-patient-1',
    email: 'ravi.kumar@example.com',
    email_verified: true,
    name: 'Ravi Kumar',
    avatar_url: null,
    created_at: ago(60 * 24 * 90),
    phone: '+919876500022',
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
  { id: 'e1', user_id: 'u-1', user_email: 'meera.s@example.com', action: 'login_failed', ip_address: '49.37.12.4', details: 'Wrong password', severity: 'warning', timestamp: ago(4) },
  { id: 'e2', user_id: 'u-2', user_email: 'dr.rao@clinic.example', action: 'mfa_enabled', ip_address: '103.21.8.19', details: 'TOTP enrolled', severity: 'info', timestamp: ago(21) },
  { id: 'e3', user_id: 'u-3', user_email: 'karan.p@example.com', action: 'account_locked', ip_address: '157.45.1.200', details: '5 failed attempts', severity: 'critical', timestamp: ago(55) },
  { id: 'e4', user_id: 'u-4', user_email: 'lakshmi.n@example.com', action: 'password_changed', ip_address: '117.99.3.7', details: null, severity: 'info', timestamp: ago(130) },
  { id: 'e5', user_id: 'u-5', user_email: 'imran.k@example.com', action: 'new_device', ip_address: '2405:201:5:1::7', details: 'Pixel 9, Android', severity: 'info', timestamp: ago(300) },
]

export const health = {
  status: 'healthy',
  version: '0.14.2',
  uptime_secs: 60 * 60 * 24 * 9 + 3600 * 5,
  components: { database: { status: 'up', latency_ms: 3 }, cache: { status: 'up', latency_ms: 1 } },
}

const adminUsers = [
  ['Meera Subramanian', 'meera.s@example.com', 'active', 'user', true],
  ['Dr. Anil Rao', 'dr.rao@clinic.example', 'active', 'admin', true],
  ['Karan Patel', 'karan.p@example.com', 'suspended', 'user', false],
  ['Lakshmi Narayanan', 'lakshmi.n@example.com', 'active', 'user', false],
  ['Imran Khan', 'imran.k@example.com', 'active', 'user', true],
].map(([name, email, status, role, has_2fa], i) => ({
  id: `u-${i + 1}`,
  email,
  email_verified: true,
  name,
  phone: `+91987650${String(1000 + i)}`,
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
  ip_address: `49.37.12.${i + 4}`,
  device_name: ['iPhone 16', 'MacBook Pro', 'Pixel 9', 'Windows PC'][i],
  device_type: ['mobile', 'desktop', 'mobile', 'desktop'][i],
  os: ['iOS 19', 'macOS 16', 'Android 16', 'Windows 11'][i],
  browser: ['Safari', 'Chrome', 'Chrome', 'Edge'][i],
  country: 'India',
  city: ['Hyderabad', 'Bengaluru', 'Chennai', 'Pune'][i],
  created_at: ago(120 + i * 40),
  expires_at: new Date(now + 3600_000 * 24 * 6).toISOString(),
}))

export const mySessions = [
  { id: 'ms-1', app_source: 'treato-health', device_name: 'This browser', device_type: 'desktop', os: 'macOS', browser: 'Safari', ip_address: '49.37.12.4', location: 'Hyderabad, India', created_at: ago(30), last_used: ago(1), is_current: true },
  { id: 'ms-2', app_source: 'treato-m-new', device_name: 'iPhone 16', device_type: 'mobile', os: 'iOS 19', browser: 'Treato app', ip_address: '106.51.2.9', location: 'Bengaluru, India', created_at: ago(60 * 24 * 3), last_used: ago(300), is_current: false },
]

export const organizations = [
  { id: 'o-1', name: 'Sunrise Clinic', slug: 'sunrise-clinic', kind: 'clinic', member_count: 14, has_sso: false, domains: ['sunriseclinic.example'], created_at: ago(60 * 24 * 200) },
  { id: 'o-2', name: 'Apollo Network', slug: 'apollo-network', kind: 'hospital_network', member_count: 220, has_sso: true, domains: ['apollo.example'], created_at: ago(60 * 24 * 320) },
]

export const groups = [
  { id: 'g-1', name: 'Platform admins', description: 'Can open the console', created_at: ago(60 * 24 * 100) },
  { id: 'g-2', name: 'Support', description: 'Read-only on users', created_at: ago(60 * 24 * 60) },
]

export const clients = [
  { client_id: 'treato-health', name: 'Treato Health', redirect_uris: ['https://app.treato.example/cb'], scopes: ['openid', 'profile', 'email', 'phone'], client_type: 'public', first_party: true, created_at: ago(60 * 24 * 300) },
  { client_id: 'treato-clinic', name: 'Treato Clinic', redirect_uris: ['https://clinic.treato.example/cb'], scopes: ['openid', 'profile', 'email'], client_type: 'confidential', first_party: true, created_at: ago(60 * 24 * 250) },
]

export const webhooks = [
  { id: 'w-1', url: 'https://hooks.treato.example/auth', events: ['user.created', 'login.failed'], enabled: true, created_at: ago(60 * 24 * 40) },
]

export const loginHistory = [
  { id: 'l-1', ip_address: '49.37.12.4', user_agent: 'Safari', device_name: 'MacBook', location: 'Hyderabad, India', method: 'otp', success: true, created_at: ago(30) },
  { id: 'l-2', ip_address: '106.51.2.9', user_agent: 'Treato app', device_name: 'iPhone 16', location: 'Bengaluru, India', method: 'passkey', success: true, created_at: ago(60 * 26) },
  { id: 'l-3', ip_address: '157.45.1.200', user_agent: 'Chrome', device_name: 'Windows PC', location: 'Unknown', method: 'password', success: false, failure_reason: 'Wrong password', created_at: ago(60 * 50) },
]

export const credentials = [
  { id: 'c-1', credential_type: 'phone', identifier: '+919876500011', is_verified: true, is_primary: true, created_at: ago(60 * 24 * 400) },
  { id: 'c-2', credential_type: 'email', identifier: 'asha.verma@treatoapp.com', is_verified: true, is_primary: false, created_at: ago(60 * 24 * 390) },
]
