/**
 * User calls added in Wave 2 ("Users, end to end"): create and invite, edit the profile, metadata, verification,
 * password reset, second factors, and the per-user feeds (devices, identities, sign-in history, organizations), plus
 * the CSV export. The list, status, role, unlock and impersonation calls stay in `lib/api.ts` (`adminApi`).
 * Server side: `crates/api/src/handlers/admin_users.rs`; metadata rules in `docs/src/concepts/user-metadata.md`.
 */
import { authedFetch, errorFromResponse, normalizeRole } from '@/lib/api'
import { errorCode } from '@/lib/errors'
import { stepUpHeaders } from '@/lib/api/console'

async function send<T>(method: string, path: string, body?: unknown, headers?: Record<string, string>): Promise<T> {
  const res = await authedFetch(path, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) throw await errorFromResponse(res)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

const enc = encodeURIComponent
const userPath = (id: string, rest = '') => `/admin/users/${enc(id)}${rest}`

function qs(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

// ── Types ─────────────────────────────────────────────────────────────────────

export interface UserSuspension {
  reason: string
  set_at: string
  set_by: string | null
}

export interface UserInvitation {
  channel: 'email' | 'phone'
  invited_at: string
  invited_by: string | null
  last_sent_at: string | null
  send_count: number
  /** The person has not signed in yet. */
  pending: boolean
}

/** GET /admin/users/:id, mapped. */
export interface UserDetailData {
  id: string
  email: string
  email_verified: boolean
  name?: string
  phone?: string
  phone_verified: boolean
  /** No real email: the account was made for a phone number. */
  phone_only: boolean
  status: string
  role: string
  created_at: string
  last_login?: string
  mfa_enabled: boolean
  failed_login_attempts: number
  locked_until?: string
  locked: boolean
  suspension: UserSuspension | null
  invitation: UserInvitation | null
}

interface RawUserDetail {
  id: string
  email: string
  email_verified: boolean
  name?: string | null
  phone?: string | null
  phone_verified?: boolean
  phone_only?: boolean
  status: string
  role: string
  created_at: string
  last_login?: string | null
  has_2fa?: boolean
  failed_login_attempts?: number
  locked_until?: string | null
  locked?: boolean
  suspension?: UserSuspension | null
  invitation?: UserInvitation | null
}

const toDetail = (u: RawUserDetail): UserDetailData => ({
  id: u.id,
  email: u.email,
  email_verified: u.email_verified,
  name: u.name || undefined,
  phone: u.phone || undefined,
  phone_verified: !!u.phone_verified,
  phone_only: !!u.phone_only,
  status: u.status,
  role: normalizeRole(u.role),
  created_at: u.created_at,
  last_login: u.last_login || undefined,
  mfa_enabled: !!u.has_2fa,
  failed_login_attempts: u.failed_login_attempts ?? 0,
  locked_until: u.locked_until || undefined,
  locked: !!u.locked,
  suspension: u.suspension ?? null,
  invitation: u.invitation ?? null,
})

export interface Delivery {
  channel: 'email' | 'phone'
  sent: boolean
  /** `email_not_configured`, `send_failed` or `sms_not_sent` when nothing went out. */
  reason: string | null
}

export interface CreateUserBody {
  email?: string
  phone?: string
  name?: string
  /** An initial password; the person must change it at first sign-in. */
  password?: string
  email_verified?: boolean
  phone_verified?: boolean
  invite?: boolean
  public_metadata?: Record<string, unknown>
  private_metadata?: Record<string, unknown>
}

export interface ProfilePatch {
  /** `null` clears. */
  name?: string | null
  email?: string
  /** `null` removes the phone (the account must keep a real email). */
  phone?: string | null
  send_verification?: boolean
}

export interface UserMetadata {
  public_metadata: Record<string, unknown>
  private_metadata: Record<string, unknown>
  updated_at: string | null
  updated_by: string | null
  max_public_bytes: number
  max_private_bytes: number
}

export interface PasskeyInfo {
  id: string
  name: string
  platform: string | null
  created_at: string
  last_used_at: string | null
}

export interface MfaState {
  totp_enabled: boolean
  backup_codes_remaining: number
  passkeys: PasskeyInfo[]
}

export interface TrustedDevice {
  id: string
  device_name: string
  browser: string
  os: string
  ip_address: string
  trusted_at: string
  last_used: string
  expires_at: string
}

export interface Identity {
  /** `email`, `phone`, `google`, `apple` or an upstream provider id. */
  kind: string
  identifier: string | null
  name: string | null
  verified: boolean | null
  primary: boolean
  added_at: string
}

export interface LoginAttemptRow {
  id: string
  success: boolean
  failure_reason: string | null
  login_method: string | null
  two_factor_used: string | null
  ip_address: string
  country: string | null
  city: string | null
  client_id: string | null
  app_source: string | null
  user_agent: string
  timestamp: string
}

export interface Membership {
  organization_id: string
  name: string
  slug: string
  kind: string
  organization_status: string
  /** `active`, `invited` or `suspended`. */
  status: string
  roles: string[]
  joined_at: string
}

export interface UsersExportFilters {
  q?: string
  status?: string
  role?: string
  mfa?: string
}

// ── Calls ─────────────────────────────────────────────────────────────────────

export const usersApi = {
  /** GET /admin/users/:id with the suspension reason and invitation record. */
  detail: async (id: string) => toDetail(await send<RawUserDetail>('GET', userPath(id))),

  /** POST /admin/users. The role is always `user`. */
  create: async (body: CreateUserBody) => {
    const r = await send<{ user: RawUserDetail; delivery: Delivery | null }>('POST', '/admin/users', body)
    return { user: toDetail(r.user), delivery: r.delivery }
  },
  /** POST /admin/users/:id/invite: send the invitation again (only before the first sign-in). */
  invite: async (id: string) => {
    const r = await send<{ user: RawUserDetail; delivery: Delivery | null }>('POST', userPath(id, '/invite'))
    return { user: toDetail(r.user), delivery: r.delivery }
  },
  /** PATCH /admin/users/:id. A changed email or phone becomes unverified and the account is signed out. */
  /** A change of email or phone needs a `console_user_contact_change` proof; a name alone needs none. */
  updateProfile: async (id: string, patch: ProfilePatch, proof?: string) =>
    toDetail(await send<RawUserDetail>('PATCH', userPath(id), patch, stepUpHeaders(proof))),
  /** PUT /admin/users/:id/verification. */
  setVerification: async (id: string, v: { email_verified?: boolean; phone_verified?: boolean }, proof?: string) =>
    toDetail(await send<RawUserDetail>('PUT', userPath(id, '/verification'), v, stepUpHeaders(proof))),
  /** POST /admin/users/:id/verification-email. */
  sendVerificationEmail: (id: string) => send<{ sent: boolean }>('POST', userPath(id, '/verification-email')),
  /**
   * POST /admin/users/:id/sign-in-link: the existing sign-in link is emailed to the person's own verified address.
   * The answer is only `{ sent: true }`: nobody but the person sees the link. Console support and up; no step-up.
   */
  sendSignInLink: (id: string) => send<{ sent: boolean }>('POST', userPath(id, '/sign-in-link')),
  /** POST /admin/users/:id/password-reset: emails a one-hour link. */
  sendPasswordReset: (id: string, proof?: string) =>
    send<{ sent: boolean; expires_in_minutes: number }>('POST', userPath(id, '/password-reset'), undefined, stepUpHeaders(proof)),

  getMetadata: (id: string) => send<UserMetadata>('GET', userPath(id, '/metadata')),
  /** Needs a `console_metadata_change` proof. */
  setMetadata: (id: string, body: { public_metadata?: Record<string, unknown>; private_metadata?: Record<string, unknown> }, proof?: string) =>
    send<UserMetadata>('PUT', userPath(id, '/metadata'), body, stepUpHeaders(proof)),

  mfa: (id: string) => send<MfaState>('GET', userPath(id, '/mfa')),
  /** The three below need a step-up proof: `console_mfa_remove` for both removals. */
  removeTotp: (id: string, proof?: string) =>
    send<{ removed: boolean }>('DELETE', userPath(id, '/mfa/totp'), undefined, stepUpHeaders(proof)),
  removePasskey: (id: string, passkeyId: string, proof?: string) =>
    send<{ removed: boolean }>('DELETE', userPath(id, `/mfa/passkeys/${enc(passkeyId)}`), undefined, stepUpHeaders(proof)),

  /** POST /admin/users/:id/sessions/revoke. `headers` carries the console step-up proof when the server asks for one. */
  revokeSessions: (id: string, headers?: Record<string, string>) =>
    send<{ revoked: boolean }>('POST', userPath(id, '/sessions/revoke'), undefined, headers),
  devices: async (id: string) => (await send<{ devices: TrustedDevice[] }>('GET', userPath(id, '/devices'))).devices ?? [],
  identities: async (id: string) => (await send<{ identities: Identity[] }>('GET', userPath(id, '/identities'))).identities ?? [],
  /** Sign-in attempts, newest first. Pass the previous page's `next_before` for the next page. */
  loginHistory: async (id: string, before?: string | null, limit = 25) => {
    const r = await send<{ attempts: LoginAttemptRow[]; next_before: string | null }>('GET', userPath(id, `/login-history${qs({ limit, before })}`))
    return { attempts: r.attempts ?? [], next_before: r.next_before ?? null }
  },
  memberships: async (id: string) => (await send<{ memberships: Membership[] }>('GET', userPath(id, '/memberships'))).memberships ?? [],

  /**
   * GET /admin/users/export: the whole filtered list as CSV. The bearer token cannot ride on a plain link, so the file
   * is fetched here and handed to the browser as a download. Returns the file name.
   */
  exportCsv: async (filters: UsersExportFilters = {}, proof?: string): Promise<string> => {
    const res = await authedFetch(`/admin/users/export${qs({ q: filters.q, status: filters.status, role: filters.role, mfa: filters.mfa })}`, { headers: stepUpHeaders(proof) })
    if (!res.ok) throw await errorFromResponse(res)
    const blob = await res.blob()
    const disposition = res.headers.get('content-disposition') ?? ''
    const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? 'users.csv'
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 10_000)
    return name
  },
}

/** Compact JSON text, as the server counts the size limit. */
export const jsonBytes = (v: unknown): number => new TextEncoder().encode(JSON.stringify(v)).length

/** What a person reads when `sendSignInLink` is refused: each code the route answers, in words, else `undefined`. */
export function signInLinkRefusal(err: unknown): string | undefined {
  switch (errorCode(err)) {
    case 'no_verified_email': return 'This account has no verified email address, so there is nowhere safe to send the link.'
    case 'account_not_active': return 'This account is not active, so it cannot sign in.'
    case 'method_disabled': return 'Sign-in links are turned off in Settings.'
    case 'rate_limited': return 'Too many sign-in links went to this address in the last hour. Try again later.'
    case 'email_not_configured': return 'Email sending is not configured here.'
    case 'send_failed': return 'The email could not be sent. Try again.'
    default: return undefined
  }
}
