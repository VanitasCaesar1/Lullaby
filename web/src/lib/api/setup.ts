/**
 * The setup-link portal's calls (enterprise SSO phase D, D11). The page has no Treato account: it holds a token for
 * a moment (from the fragment), trades it and an emailed code for the `__Host-lullaby_setup` cookie, and every later
 * call rides on that cookie. These calls never use `authedFetch`: a `401` here is "open the link again", not "sign in
 * to Treato", and must not start the console's sign-in-again flow.
 */

import type { SpKeyState } from '../samlSp'

export class SetupError extends Error {
  constructor(public status: number, public code: string, message: string, public retryAfter?: number) {
    super(message)
  }
}

async function call<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<{ data: T; etag: string | null }> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    let parsed: { error?: unknown; message?: unknown } = {}
    try { parsed = text ? JSON.parse(text) : {} } catch { parsed = {} }
    const code = typeof parsed.error === 'string' ? parsed.error : ''
    const message = typeof parsed.message === 'string' ? parsed.message : code
    const ra = res.headers.get('retry-after')
    throw new SetupError(res.status, code, message, ra && /^\d+$/.test(ra) ? parseInt(ra, 10) : undefined)
  }
  const etag = res.headers.get('etag')
  if (res.status === 204) return { data: undefined as T, etag }
  const text = await res.text()
  return { data: (text ? JSON.parse(text) : undefined) as T, etag }
}

export interface SetupDomain {
  id: string
  domain: string
  verification_method: 'dns_text' | 'dns_cname' | 'http_file'
  verified: boolean
  approved: boolean
  removable: boolean
  /** Only for an unverified row. */
  verification_token?: string
  instructions?: string
}

export interface SetupTest {
  id: string
  status: string
  reason: string | null
  email: string | null
  attributes: string[]
  idp_mfa: boolean | null
  /** Whether the IdP encrypted the assertion, and the cipher used or refused (a name only). */
  encrypted?: boolean | null
  encryption_algorithm?: string | null
  created_at: string
}

export interface SetupDraft {
  version: number
  status: 'editing' | 'submitted'
  config: Record<string, unknown>
  diff: { field: string; old?: unknown; new?: unknown; secret?: boolean }[]
  tested: { at: string } | null
  via_setup_link: boolean
}

export interface ScimToken {
  id: string
  label: string | null
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
}

export interface ScimError {
  at: string
  method: string
  route: string
  status: number
  scim_type: string | null
  detail: string | null
}

/** The directory as the portal shows it: counts and this link's own tokens, never a person. */
export interface ScimDirectory {
  id: string
  base_url: string
  state: 'observing' | 'authoritative' | 'paused'
  counts: { users: number; active: number; groups: number; pending_create: number; created: number; linked: number; pending_link: number; unlinked: number; conflict: number }
  tokens: ScimToken[]
  /** Live tokens somebody else made: counted, not described. */
  other_live_tokens: number
  queue: { pending: number; failed: number }
  last_errors: ScimError[]
}

export type ScimStep =
  | { available: false; /** Set when the directory exists but is no longer `observing`. */ reason?: 'directory_not_observing' }
  | { available: true; directory: ScimDirectory | null }

export interface SetupState {
  org: { name: string; slug: string; kind: string }
  intents: string[]
  expires_at: string
  fresh: boolean
  domains?: SetupDomain[]
  scim?: ScimStep
  sso?: {
    sp: {
      saml_entity_id: string; saml_acs_url: string; saml_metadata_url: string; oidc_callback_url: string
      /** The SAML SP key's public side, or `none` until `prepareSaml` runs. */
      saml_sp_key?: SpKeyState
    }
    live: Record<string, unknown> | null
    draft: SetupDraft | null
    tests: SetupTest[]
  }
}

export type SamlInput = { metadata_url?: string; metadata_xml?: string; idp_entity_id?: string; idp_sso_url?: string; idp_certificate?: string }
export type OidcInput = { issuer: string; client_id: string; client_secret?: string }

const ifMatch = (version?: number): Record<string, string> => (version === undefined ? {} : { 'If-Match': `"${version}"` })

export const setupApi = {
  open: (token: string) => call<{ request_id: string; contact_masked: string }>('POST', '/setup/open', { token }).then((r) => r.data),
  verify: (token: string, requestId: string, code: string) =>
    call<{ org: SetupState['org']; intents: string[]; expires_at: string }>('POST', '/setup/verify', { token, request_id: requestId, code }).then((r) => r.data),
  state: () => call<SetupState>('GET', '/setup/state').then((r) => r.data),
  logout: () => call<void>('DELETE', '/setup/session').then(() => undefined),
  complete: () => call<{ completed: boolean }>('POST', '/setup/complete').then((r) => r.data),

  addDomain: (domain: string, method: SetupDomain['verification_method']) =>
    call<SetupDomain>('POST', '/setup/domains', { domain, verification_method: method }).then((r) => r.data),
  verifyDomain: (id: string) =>
    call<{ verified: boolean; detail?: string }>('POST', `/setup/domains/${encodeURIComponent(id)}/verify`).then((r) => r.data),
  removeDomain: (id: string) => call<void>('DELETE', `/setup/domains/${encodeURIComponent(id)}`).then(() => undefined),

  saveSaml: (input: SamlInput, version?: number) =>
    call<{ draft?: { version: number } }>('POST', '/setup/sso/saml', input, ifMatch(version)).then((r) => r.data),
  saveOidc: (input: OidcInput, version?: number) =>
    call<{ draft?: { version: number } }>('POST', '/setup/sso/oidc', input, ifMatch(version)).then((r) => r.data),
  /** Make the connection's SP key so the metadata carries its certificate (idempotent). */
  prepareSaml: () => call<{ created: boolean; sp_key: SpKeyState }>('POST', '/setup/sso/saml/prepare').then((r) => r.data),
  startTest: () => call<{ redirect: string }>('POST', '/setup/sso/tests', {}).then((r) => r.data),
  submit: (version: number) =>
    call<{ version: number; status: string; owners_mailed: boolean }>('POST', '/setup/sso/draft/submit', undefined, ifMatch(version)).then((r) => r.data),
  scim: () => call<ScimStep>('GET', '/setup/scim').then((r) => r.data),
  createDirectory: () => call<{ id: string; base_url: string; state: string }>('POST', '/setup/scim/directory').then((r) => r.data),
  /** The token is in this answer and nowhere else. */
  createScimToken: (label?: string) =>
    call<{ id: string; token: string; label: string | null; created_at: string }>('POST', '/setup/scim/tokens', label ? { label } : {}).then((r) => r.data),
  revokeScimToken: (id: string) => call<void>('DELETE', `/setup/scim/tokens/${encodeURIComponent(id)}`).then(() => undefined),
  freshCode: () => call<{ request_id: string }>('POST', '/setup/fresh-code').then((r) => r.data),
  verifyFreshCode: (requestId: string, code: string) =>
    call<{ fresh_until: string }>('POST', '/setup/fresh-code/verify', { request_id: requestId, code }).then((r) => r.data),
  discard: (version: number) => call<void>('DELETE', '/setup/sso/draft', undefined, ifMatch(version)).then(() => undefined),
}
