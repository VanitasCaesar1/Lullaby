// Mock API for the hosted sign-in pages (Universal Login, consent, device, recovery, links).
// There is no backend: what a person types picks the answer, so a script can walk every step.
//
// Phone numbers are typed with their country code: the page adds none.
//
//   identifier  +14155550111         existing phone account, code sign-in
//               asha@example.com     existing email account with a password and a passkey
//               new@example.com      no account yet (inline register)
//   password    wrong                refused ("Wrong password")
//               locked               refused with a lockout countdown
//               mfa                  asks for an authenticator code
//               enroll               must set up 2-step verification
//   code        000000               refused; anything else signs in
//   identifier  a@corp.example       on an SSO domain: status "sso" with Acme Corporation (a@strict.example: Strict Industries, SSO only)
//   handoff     #h=idp...            started at the organization's portal ("Continue as"); any other secret finishes
//               #h=gone...           refused as invalid_handoff
//   link proof  code 000000          refused (invalid_proof); anything else gives a handoff
//
// Registered from index.mjs. First match wins there, so these patterns are only the sign-in endpoints.
const ok = (body) => ({ status: 200, body })
const refuse = (status, error, extra = {}) => ({ status, body: { error, ...extra } })

const TOKENS = { access_token: 'mock-member', refresh_token: 'mock-member-refresh', token_type: 'Bearer', expires_in: 900 }

const BRANDING = {
  'acme-web': { name: 'Acme Web', privacy_policy_url: 'https://acme.example/privacy', terms_url: 'https://acme.example/terms' },
  'brand-demo': { name: 'Northwind', primary_color: '#0f766e', login_message: 'Sign in with your Northwind account.' },
}

/** The POST bodies arrive as parsed JSON through `ctx.body` (the harness passes it when it can). */
export const signinRoutes = [
  // The public sign-in experience (GET /sign-in-experience): what the service calls itself and which identifiers it takes.
  ['GET', /^\/sign-in-experience$/, () => ok({
    product_name: 'Lullaby',
    ldap_sign_in: false,
    sign_in: [
      { identifier: 'email', verification_code: true, password: true, is_password_primary: false, magic_link: false },
      { identifier: 'phone', verification_code: true, password: false, is_password_primary: false, magic_link: false },
    ],
  })],
  ['POST', /^\/identify$/, (_m, { body }) => {
    const id = String(body?.identifier ?? '')
    if (Array.isArray(body?.supports) && body.supports.includes('sso') && id.endsWith('@strict.example')) {
      return ok({ status: 'sso', sso: { org_slug: 'strict-industries', org_name: 'Strict Industries', required: true }, methods: ['sso'], otp_channels: [], default_channel: 'email', is_email: true })
    }
    if (Array.isArray(body?.supports) && body.supports.includes('sso') && id.endsWith('@corp.example')) {
      return ok({ status: 'sso', sso: { org_slug: 'acme', org_name: 'Acme Corporation', required: false }, methods: ['sso', 'email_otp'], otp_channels: [], default_channel: 'email', is_email: true })
    }
    if (id.startsWith('new@')) return ok({ status: 'new_user', methods: [], otp_channels: [], default_channel: 'email', is_email: true })
    if (id.includes('@')) {
      return ok({
        status: 'existing_user', first_name: 'Asha', methods: ['password', 'email_otp', 'passkey'], otp_channels: ['email'],
        default_channel: 'email', is_email: true, password_set: true, passkey_available: false,
      })
    }
    return ok({
      status: 'existing_user', first_name: 'Daniel', methods: ['otp', 'password'], otp_channels: ['sms'],
      default_channel: 'sms', is_email: false, password_set: true, passkey_available: false,
    })
  }],
  ['POST', /^\/sso\/([^/]+)\/start$/, () => ok({ redirect: 'https://idp.example.test/authorize?client_id=lullaby' })],
  ['POST', /^\/sso\/handoff$/, (_m, { body }) => {
    const secret = String(body?.handoff ?? '')
    if (secret.startsWith('gone')) return refuse(400, 'invalid_handoff', { message: 'This sign-in link is no longer valid. Sign in again.' })
    return ok({
      ...TOKENS, initiated: secret.startsWith('idp') ? 'idp' : 'sp', flow_id: null,
      account: { email_masked: 'a***@corp.example', org_name: 'Acme Corporation' }, replaces_other_account: secret.startsWith('idpother'),
    })
  }],
  ['POST', /^\/sso\/link\/passkey-options$/, () => ok({ publicKey: { challenge: 'AAAA', rpId: 'localhost', timeout: 60000, userVerification: 'required' } })],
  ['POST', /^\/sso\/link\/email-code$/, () => ({ status: 202, body: { sent: true } })],
  ['POST', /^\/sso\/link\/verify$/, (_m, { body }) => (
    String(body?.proof) === '000000' ? refuse(400, 'invalid_proof', { message: 'That did not confirm your account.' }) : ok({ handoff: 'sp-handoff-secret-0123456789abcdef' })
  )],
  ['POST', /^\/(otp\/send|email\/otp\/send)$/, () => ok({ request_id: 'req-1', message: 'sent' })],
  ['POST', /^\/(phone|email)\/otp\/verify$/, (_m, { body }) => {
    const code = String(body?.otp ?? body?.code ?? '')
    return code === '000000' ? refuse(401, 'Invalid OTP') : ok({ ...TOKENS, user_id: 'u-member-1', is_new_user: false })
  }],
  ['POST', /^\/login(\/phone)?$/, (_m, { body }) => {
    const pw = String(body?.password ?? '')
    if (pw === 'wrong') return refuse(401, 'Invalid credentials')
    if (pw === 'locked') return refuse(429, 'Account temporarily locked. Try again in 240 seconds')
    if (pw === 'mfa') return ok({ requires_mfa: true, mfa_token: 'mfa-1', mfa_methods: ['totp', 'backup'] })
    if (pw === 'enroll') return ok({ requires_mfa: true, mfa_token: 'enroll-1', enrollment_required: true })
    return ok(TOKENS)
  }],
  ['POST', /^\/login\/mfa$/, (_m, { body }) => (String(body?.code) === '000000' ? refuse(401, 'Invalid OTP') : ok(TOKENS))],
  ['POST', /^\/2fa\/totp\/setup$/, () => ok({ qr_uri: 'otpauth://totp/Lullaby:asha@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Lullaby', secret: 'JBSW Y3DP EHPK 3PXP' })],
  ['POST', /^\/2fa\/totp\/enable$/, () => ok({ enabled: true, backup_codes: ['k7m2-9xqp', 'a4vd-3tle', 'p8rw-6nzc', 'h2jb-5ysu', 'e9gx-1qfo', 'm3ta-7wkd', 'z6cn-4ihv', 'u1lo-8bre'] })],
  ['GET', /^\/account\/legal\/pending$/, () => ok({
    required: true, pending: [{ notice_id: 'n-1', version: 3, title: 'Terms of service and privacy policy', body_url: 'https://example.com/terms' }],
  })],
  ['POST', /^\/authorize$/, () => ok({ redirect_uri: '/authorize/consent?client_id=acme-web' })],
  // Code-first sign-up (crates/api/src/handlers/register_email.rs); POST /register is closed.
  ['POST', /^\/register\/email\/start$/, () => ok({ signup_token: 'st-1', request_id: 'rq-1', message: 'Code sent' })],
  ['POST', /^\/register\/email\/(verify|password)$/, () => ok({ signup_token: 'st-1', email: 'new@example.com', step: 'password', email_verified: true })],
  ['POST', /^\/register\/email\/complete$/, () => ok({ user_id: 'u-new', access_token: 'at-new', refresh_token: 'rt-new', token_type: 'Bearer', expires_in: 900 })],
  // The real answer (crates/api/src/handlers/branding.rs): `client_id` and `name`, then the optional theming and legal
  // fields, null when unset. acme-web keeps Lullaby's default colour; brand-demo has its own colour and a message.
  ['GET', /^\/clients\/([^/]+)\/branding$/, (m) => ok({
    client_id: m[1],
    name: 'Example App',
    logo_url: null, primary_color: null, background_color: null, accent_color: null, custom_css_url: null, favicon_url: null,
    login_message: null, privacy_policy_url: null, terms_url: null,
    ...BRANDING[m[1]],
  })],
  ['GET', /^\/device\/status$/, (_m, { search }) => (
    /user_code=BAD/i.test(search ?? '')
      ? refuse(404, 'That code is not valid or has expired')
      : ok({ client_name: 'Acme TV', client_description: 'Watch on the big screen', scopes: ['openid', 'profile', 'offline_access'] })
  )],
  ['POST', /^\/device\/authorize$/, () => ok({})],
  ['POST', /^\/magic-link\/verify$/, () => refuse(401, 'invalid_or_expired_link')],
  ['POST', /^\/organizations\/invitations\/([^/]+)\/accept$/, (m) => (
    m[1] === 'bad' ? refuse(404, 'Not found') : ok({ organization_id: 'org-1', roles: [{ id: 'r1', name: 'Member' }, { id: 'r2', name: 'Support lead' }] })
  )],
  ['POST', /^\/token$/, () => refuse(400, 'invalid_grant', { error_description: 'code expired' })],
  ['POST', /^\/email\/verify\/([^/]+)$/, (m) => (m[1] === 'bad' ? refuse(400, 'This verification link has expired') : ok({}))],
  ['POST', /^\/password\/reset\/request$/, () => ok({})],
  ['POST', /^\/password\/reset\/[^/]+$/, () => ok({})],
  ['POST', /^\/reset-password\/initiate$/, () => ok({ request_id: 'rp-1' })],
  ['POST', /^\/reset-password\/complete$/, () => ok({})],
  ['POST', /^\/recovery\/initiate$/, () => ok({ attempt_id: 'a-1' })],
  ['POST', /^\/recovery\/send$/, () => ok({})],
  ['POST', /^\/recovery\/verify$/, (_m, { body }) => (String(body?.code) === '000000' ? refuse(400, 'invalid_code') : ok({ reset_token: 'rt-1' }))],
  ['POST', /^\/recovery\/complete$/, () => ok({ authenticator_removed: true })],
]
