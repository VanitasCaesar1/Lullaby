/**
 * Console calls: the second-factor rule, step-up before destructive actions, and the
 * analytics time series. Server side: `crates/api/src/handlers/console_guard.rs` (site/content/docs/operations/admin-console.mdx) and
 * `analytics.rs` (site/content/docs/operations/admin-console.mdx).
 *
 * Step-up in one paragraph: a destructive console route answers `403 {"error":"step_up_required"}` without a proof.
 * The confirm dialog (`ConfirmDialog` with `stepUp="<purpose>"`) gets a proof from `POST /account/step-up` (an
 * authenticator code, a passkey, or a code sent to the verified phone or email) and the caller sends it as
 * `X-Lullaby-Step-Up` (`stepUpHeaders(proof)`). A proof serves one action, for one purpose, for five minutes.
 */
import { authedFetch, errorFromResponse } from '@/lib/api'
import { errorCode } from '@/lib/errors'
import { parsePublicKeyOptions, serializeAssertionForServer } from '@/lib/webauthn'

/** The destructive console actions a proof is minted for (`ConsolePurpose` on the server). */
export type StepUpPurpose =
  | 'console_user_delete'
  | 'console_user_ban'
  | 'console_org_delete'
  | 'console_org_restore'
  | 'console_client_delete'
  | 'console_secret_rotate'
  | 'console_sessions_revoke_all'
  | 'console_impersonation_end'
  | 'console_org_transfer'
  | 'console_mfa_remove'
  | 'console_user_verification'
  | 'console_user_password_reset'
  | 'console_users_export'
  | 'console_role_change'
  // The account-takeover writes (server ce66ac3):
  /** PATCH /admin/users/:id when the email or phone changes. */
  | 'console_user_contact_change'
  /** PUT /clients/:id, and POST /clients with `first_party: true`. */
  | 'console_client_change'
  /** PUT and DELETE /admin/upstream-providers/:id (PUT also adds one). */
  | 'console_upstream_change'
  /** Org SSO configure or remove by platform-admin power (not as the owner or an org Owner/Admin). */
  | 'console_org_sso_change'
  /** SAML SP key rotate, promote, cancel and revoke by platform-admin power. */
  | 'console_org_sp_key_change'
  /** POST /admin/impersonate/:user_id. */
  | 'console_impersonation_start'
  /** PUT /admin/sign-in-experience. */
  | 'console_sign_in_experience_change'
  /** PUT /admin/organizations/:id/mfa-required. */
  | 'console_org_mfa_change'
  /** PUT /admin/retention/:class. */
  | 'console_retention_change'
  /** POST /admin/webhooks, DELETE /admin/webhooks/:id, and an update that sends `url` or `include_pii: true`. */
  | 'console_webhook_change'
  /** POST /admin/signing-keys/rotate (console Owner role). */
  | 'console_signing_key_rotate'
  /** POST /admin/signing-keys/:kid/revoke (console Owner role). */
  | 'console_signing_key_revoke'
  /**
   * Creating an organization API key, machine app or machine credential. Not anchored: a passkey, the app or a
   * code is enough. Revoking and disabling need none.
   */
  | 'org_credential_create'
  /**
   * POST /merge/initiate: the signed-in account re-proves itself before another account is merged into it. Not
   * anchored and not factor-only: a passkey, the app or a code to the account's own verified phone or inbox is enough.
   */
  | 'account_merge'
  /** Log-stream writes and the test button (console Owner role). */
  | 'console_log_stream_change'
  /** POST /admin/authz/outbox/:id/retry and POST /admin/authz/reconcile. */
  | 'console_authz_repair'
  /** POST, PUT and DELETE /admin/developer-scopes. */
  | 'console_developer_scope_change'
  /** POST, PUT and DELETE /admin/global-roles, /admin/organization-scopes and /admin/organization-roles. */
  | 'console_access_catalog_change'
  /** POST /admin/consent-notices. */
  | 'console_consent_notice_publish'
  /** POST /admin/erasure-jobs/:id/cancel. */
  | 'console_erasure_cancel'
  /** PUT /admin/users/:id/metadata and PUT /admin/organizations/:id/metadata. */
  | 'console_metadata_change'
  /** PUT /admin/users/:id/minor. */
  | 'console_user_minor_change'
  /** PUT and DELETE /admin/messaging/:channel: whoever sets the email or SMS provider receives every sign-in code. */
  | 'console_messaging_change'
  /** PUT and DELETE /admin/branding and /admin/clients/:id/branding: what every sign-in page shows and says. */
  | 'console_branding_change'
  /** POST /admin/management-keys: a bearer credential for the admin API. */
  | 'console_management_key_change'
  /**
   * Creating, changing, giving or deleting an organization's custom role that holds an administrative scope
   * (members, settings, billing or credentials write). Not anchored: a passkey, the app or a code is enough.
   */
  | 'console_org_role_change'
  // Account security (server 39550c8), not a console action:
  /**
   * POST /2fa/passkey/register/start, and POST /2fa/totp/setup while the app is off, on an account that already has a
   * passkey or the app. Minted only with a passkey or the app: the server refuses `method: "otp"` for it.
   */
  | 'factor_enrol'
  /**
   * POST /2fa/backup/regenerate, and DELETE /2fa/totp (the account page sends a current code there instead). Minted only
   * with a passkey or the app: the server refuses `method: "otp"` for it (`400 factor_proof_required`). Without it the
   * server answers `403 step_up_required` with `purpose: "mfa_change"`.
   */
  | 'mfa_change'
  /** DELETE /2fa/passkeys/:id. Minted like `mfa_change` (passkey or app only); the 403 carries `purpose: "passkey_change"`. */
  | 'passkey_change'
  /**
   * DELETE /account/sso-links/:org_id. Minted only with a passkey or the app that is anchored for the organization it
   * names (`organization_id`): the server refuses `method: "otp"` for it.
   */
  | 'sso_link_remove'
  /**
   * PUT /organizations/:id/policy and a sign-in field of PUT /organizations/:id (B5a/B5b). Minted
   * only with a passkey or the app that is anchored for the organization it names: the server refuses `method: "otp"`.
   */
  | 'sso_policy_change'
  /**
   * POST and DELETE /organizations/:id/setup-link: issuing or revoking the IT setup link. Minted
   * only with a passkey or the app that is anchored for the organization it names: the server refuses `method: "otp"`.
   */
  | 'setup_link_manage'
  /**
   * POST .../sso/saml/sp-key/{rotate,promote,revoke} and DELETE .../sp-key/next: an owner changing a SAML connection's SP key.
   * Minted only with a passkey or the app that is anchored for the organization it names: the
   * server refuses `method: "otp"`.
   */
  | 'sso_sp_key_change'
  /**
   * Directory sync (SCIM): creating the directory or a token (`scim_manage`), switching it between
   * observing, authoritative and paused (`scim_authority`) and mapping IdP groups to roles (`scim_group_map`). Minted
   * only with a passkey or the app that is anchored for the organization it names: the server refuses `method: "otp"`.
   */
  | 'scim_manage'
  | 'scim_authority'
  | 'scim_group_map'
  /**
   * Creating, changing, deleting, rotating, testing or replaying an organization's own webhook (`/organizations/:id/webhooks`).
   * Minted only with a passkey or the app that is anchored for the organization it names (`organization_id`): the server
   * refuses `method: "otp"`.
   */
  | 'org_webhook_change'

export const STEP_UP_HEADER = 'X-Lullaby-Step-Up'

/** The header that carries `proof`, or nothing when there is none (an action the server does not guard). */
export function stepUpHeaders(proof?: string): Record<string, string> | undefined {
  return proof ? { [STEP_UP_HEADER]: proof } : undefined
}

/** What the server sends when a call needs a proof, or an administrator needs a second factor. */
export const STEP_UP_REQUIRED = 'step_up_required'
export const ADMIN_MFA_REQUIRED = 'admin_mfa_required'
/** The administrator has a second factor, but this session's sign-in did not use it: sign in again with it. */
export const ADMIN_MFA_SIGN_IN_REQUIRED = 'admin_mfa_sign_in_required'
/** A console route was called without the hosted sign-in's browser session. */
export const CONSOLE_SESSION_REQUIRED = 'console_session_required'

/** Text for the console refusals, from the error's code (or a bare code); everything else is `undefined`. */
export function consoleErrorText(err: unknown): string | undefined {
  const code = typeof err === 'string' ? err : errorCode(err)
  if (code === STEP_UP_REQUIRED) return "Confirm it's you again to continue."
  if (code === ADMIN_MFA_REQUIRED) return 'Set up two-step verification to use the console.'
  if (code === ADMIN_MFA_SIGN_IN_REQUIRED) return 'Sign in again with your second factor to use the console.'
  if (code === CONSOLE_SESSION_REQUIRED) return 'Sign in again on this site to use the console.'
  return undefined
}

async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await authedFetch(path, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) throw await errorFromResponse(res)
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

// ── Step-up ───────────────────────────────────────────────────────────────────

export interface StepUpProof {
  proof_token: string
  purpose: StepUpPurpose
  expires_in: number
}

export interface StepUpCodeSent {
  request_id: string
  channel: 'sms' | 'email'
  destination_hint: string
}

export const stepUpApi = {
  /** POST /account/step-up/otp: a code to the verified phone, else the verified email. */
  sendCode: () => send<StepUpCodeSent>('POST', '/account/step-up/otp'),
  /** POST /account/step-up with an authenticator code. */
  withTotp: (purpose: StepUpPurpose, code: string, organizationId?: string) =>
    send<StepUpProof>('POST', '/account/step-up', { purpose, method: 'totp', code: code.trim(), organization_id: organizationId }),
  /** POST /account/step-up with the code sent by `sendCode`. */
  withCode: (purpose: StepUpPurpose, requestId: string, otp: string) =>
    send<StepUpProof>('POST', '/account/step-up', { purpose, method: 'otp', request_id: requestId, otp: otp.trim() }),
  /** The browser's passkey prompt, then POST /account/step-up with its answer. */
  withPasskey: async (purpose: StepUpPurpose, organizationId?: string) => {
    const start = await send<{ challenge_id: string; challenge: unknown }>('POST', '/account/step-up/passkey/start')
    const credential = (await navigator.credentials.get({
      publicKey: { ...parsePublicKeyOptions(start.challenge), userVerification: 'required', timeout: 120000 },
    })) as PublicKeyCredential | null
    if (!credential) throw new Error('The passkey prompt was closed.')
    return send<StepUpProof>('POST', '/account/step-up', {
      purpose,
      method: 'passkey',
      challenge_id: start.challenge_id,
      credential: serializeAssertionForServer(credential),
      organization_id: organizationId,
    })
  },
}

// ── Analytics ─────────────────────────────────────────────────────────────────

/** The range every analytics call takes: `YYYY-MM-DD`, UTC, both days included. */
export interface DateRange {
  from: string
  to: string
}

export interface CountPoint {
  date: string
  count: number
}

export interface SignupsSeries extends DateRange {
  total: number
  series: CountPoint[]
}

export interface ActiveUsersSeries extends DateRange {
  granularity: 'day' | 'month'
  series: CountPoint[]
  latest: { dau: number; mau: number }
}

export interface Outcome {
  success: number
  failure: number
}

export interface SignInsSeries extends DateRange {
  totals: Outcome
  days: Array<{ date: string } & Outcome>
  methods: Array<{ method: string } & Outcome>
  rows: Array<{ date: string; method: string } & Outcome>
}

export interface MfaPoint {
  date: string
  new_with_mfa: number
  new_totp: number
  new_passkey: number
  users: number
  with_mfa: number
  with_totp: number
  with_passkey: number
  adoption_rate: number
}

export interface MfaSeries extends DateRange {
  current: { users: number; with_mfa: number; with_totp: number; with_passkey: number; adoption_rate: number }
  series: MfaPoint[]
}

const range = ({ from, to }: DateRange) => `from=${from}&to=${to}`

export const analyticsApi = {
  signups: (r: DateRange) => send<SignupsSeries>('GET', `/admin/analytics/signups?${range(r)}`),
  activeUsers: (r: DateRange, granularity: 'day' | 'month') =>
    send<ActiveUsersSeries>('GET', `/admin/analytics/active-users?${range(r)}&granularity=${granularity}`),
  signIns: (r: DateRange) => send<SignInsSeries>('GET', `/admin/analytics/sign-ins?${range(r)}`),
  mfa: (r: DateRange) => send<MfaSeries>('GET', `/admin/analytics/mfa?${range(r)}`),
}
