/**
 * An organization's API keys and machine apps in the console (Wave 4, M4). The pages
 * (`pages/account/OrgDevelopersTab.tsx`, `pages/dashboard/DeveloperScopes.tsx`) are thin: who sees what, what a request
 * may carry, how the one-time secret is held, and what is live versus history all live here, so they are tested without
 * a DOM. Server side: `crates/api/src/handlers/org_credentials.rs` and `developer_scopes.rs`.
 *
 * - A key (`lsk_...`) lets a service call Treato ID's verify route; a machine app (`m2m_...`) trades a credential
 *   (`lsm_...`) at `/token` for a short-lived JWT. Both belong to the organization, never to a person.
 * - The secret is in the create answer and nowhere else. The page keeps it in one piece of state, in a dialog, until the
 *   person closes it; the rows the lists keep never hold it (`secretFromKey` and `secretFromCredential` split them).
 * - Creating needs a seat held directly in the organization with `org:credentials:write` and a fresh step-up proof.
 *   A platform administrator reads, revokes and disables, and creates nothing.
 */
import type { TagTone } from '@/components/soft/soft-kit'
import type { StepUpPurpose } from '@/lib/api/console'

/** The proof every create asks for (a key, an app, a credential). Revoking and disabling need none. */
export const CREDENTIAL_PURPOSE: StepUpPurpose = 'org_credential_create'
/** The organization scope that lets a seat create credentials. */
export const CREDENTIALS_SCOPE = 'org:credentials:write'

export const MAX_NAME_CHARS = 100
export const MAX_SCOPES = 20

/** Days a key may live (the server's cap is 365, default 90). */
export const KEY_EXPIRY = { options: [30, 90, 180, 365], default: 90, max: 365 }
/** Days a machine credential may live (cap 730, default 365). */
export const CREDENTIAL_EXPIRY = { options: [90, 365, 730], default: 365, max: 730 }

export type CredentialStatus = 'active' | 'revoked' | 'expired'

/** One key as the list sends it: a short display (marker, 6 characters of the id, last 4 of the secret), never the secret. */
export interface ApiKeyRow {
  id: string
  display: string
  name: string
  scopes: string[]
  status: CredentialStatus
  created_by: string
  created_at: string
  expires_at: string
  last_used_at: string | null
  revoked_at: string | null
  revoked_by: string | null
}

/** The answer to creating a key: the only response that ever carries `key`. */
export interface CreatedApiKey {
  key: string
  api_key: ApiKeyRow
}

export interface CredentialRow {
  id: string
  display: string
  hint: string
  status: CredentialStatus
  created_by: string
  created_at: string
  expires_at: string
  last_used_at: string | null
  revoked_at: string | null
}

export interface MachineAppRow {
  client_id: string
  name: string
  scopes: string[]
  created_by: string
  created_at: string
  disabled_at: string | null
  credentials: CredentialRow[]
}

/** The answer to creating a credential: the only response that ever carries `secret`. */
export interface CreatedCredential {
  secret: string
  credential: CredentialRow
}

export interface DeveloperScope {
  name: string
  description: string
  retired_at?: string | null
  created_at?: string
}

export interface CreateKeyBody {
  name: string
  scopes: string[]
  expires_in_days: number
}

export interface CreateAppBody {
  name: string
  scopes: string[]
}

// ── Who sees what ───────────────────────────────────────────────────

export type Standing = 'seat' | 'platform' | 'none'

/**
 * What the person may do with this organization's credentials. `myScopes` is what the scopes route sends (own and
 * inherited): the server decides on the seat held directly, so a parent organization's administrator may see the tab and be
 * refused there, with a message.
 */
export function standing(myScopes: string[], isPlatformAdmin: boolean): Standing {
  if (myScopes.includes(CREDENTIALS_SCOPE)) return 'seat'
  return isPlatformAdmin ? 'platform' : 'none'
}

/** Why Create is not offered, or null when it is. */
export function createBlock(who: Standing): string | null {
  switch (who) {
    case 'seat': return null
    case 'platform': return 'Only a seat holder of this organization can create keys and apps. A Treato administrator can list, revoke and disable them.'
    default: return 'Creating keys and apps needs an Owner or Admin seat in this organization.'
  }
}

// ── Live and history ────────────────────────────────────────────────

/** Active keys first; revoked and expired ones are history. Order is kept. */
export function splitKeys(keys: ApiKeyRow[]): { live: ApiKeyRow[]; past: ApiKeyRow[] } {
  return {
    live: keys.filter((k) => k.status === 'active'),
    past: keys.filter((k) => k.status !== 'active'),
  }
}

/** The keys with `id` marked revoked (a copy; nothing else changes), so it leaves the live list at once. */
export function markKeyRevoked(keys: ApiKeyRow[], id: string, by: string, at: string): ApiKeyRow[] {
  return keys.map((k) => (k.id === id && k.status === 'active' ? { ...k, status: 'revoked', revoked_at: at, revoked_by: by } : k))
}

export function splitApps(apps: MachineAppRow[]): { live: MachineAppRow[]; disabled: MachineAppRow[] } {
  return {
    live: apps.filter((a) => !a.disabled_at),
    disabled: apps.filter((a) => !!a.disabled_at),
  }
}

export function liveCredentials(app: MachineAppRow): CredentialRow[] {
  return app.credentials.filter((c) => c.status === 'active')
}

export function statusTag(status: CredentialStatus): { label: string; tone: TagTone } {
  switch (status) {
    case 'active': return { label: 'Active', tone: 'positive' }
    case 'revoked': return { label: 'Revoked', tone: 'error' }
    default: return { label: 'Expired', tone: 'neutral' }
  }
}

// ── The scope picker ────────────────────────────────────────────────

export interface ScopeOption {
  name: string
  description: string
}

/** What the picker offers: the registry's scopes that are not retired, by name. Nothing else can be picked. */
export function scopeOptions(registry: DeveloperScope[]): ScopeOption[] {
  return registry
    .filter((s) => !s.retired_at)
    .map((s) => ({ name: s.name, description: s.description }))
    .sort((a, b) => a.name.localeCompare(b.name))
}

/** `name` added to the picks, or removed when it is there; the order of picking is kept. */
export function toggleScope(selected: string[], name: string): string[] {
  return selected.includes(name) ? selected.filter((s) => s !== name) : [...selected, name]
}

/** Why the picks are refused, or null: one to twenty, every one an option. */
export function validateScopes(selected: string[], options: ScopeOption[]): string | null {
  if (selected.length === 0) return 'Pick at least one scope.'
  if (selected.length > MAX_SCOPES) return `Pick at most ${MAX_SCOPES} scopes.`
  const offered = new Set(options.map((o) => o.name))
  if (selected.some((s) => !offered.has(s))) return 'A scope you picked is not available any more. Pick again.'
  return null
}

// ── Create requests ─────────────────────────────────────────────────

type Checked<T> = { ok: true; body: T } | { ok: false; error: string }

function checkedName(raw: string): { ok: true; name: string } | { ok: false; error: string } {
  const name = raw.trim()
  if (!name) return { ok: false, error: 'Give it a name.' }
  if (name.length > MAX_NAME_CHARS) return { ok: false, error: `Keep the name to ${MAX_NAME_CHARS} characters.` }
  return { ok: true, name }
}

/** The body of a key, or why it is refused (checked before a proof is spent). */
export function keyRequest(input: { name: string; scopes: string[]; days: number }, options: ScopeOption[]): Checked<CreateKeyBody> {
  const name = checkedName(input.name)
  if (!name.ok) return name
  const scopes = validateScopes(input.scopes, options)
  if (scopes) return { ok: false, error: scopes }
  if (!Number.isInteger(input.days) || input.days < 1 || input.days > KEY_EXPIRY.max) {
    return { ok: false, error: `A key lasts 1 to ${KEY_EXPIRY.max} days.` }
  }
  return { ok: true, body: { name: name.name, scopes: input.scopes, expires_in_days: input.days } }
}

export function appRequest(input: { name: string; scopes: string[] }, options: ScopeOption[]): Checked<CreateAppBody> {
  const name = checkedName(input.name)
  if (!name.ok) return name
  const scopes = validateScopes(input.scopes, options)
  if (scopes) return { ok: false, error: scopes }
  return { ok: true, body: { name: name.name, scopes: input.scopes } }
}

export function expiryLabel(days: number): string {
  if (days % 365 === 0) return days === 365 ? '1 year' : `${days / 365} years`
  return `${days} days`
}

// ── The one-time secret ─────────────────────────────────────────────

export interface OneTimeSecret {
  kind: 'api_key' | 'machine_secret'
  title: string
  value: string
  /** What to do with it, in one line. */
  howTo: string
}

/**
 * Splits a create answer into the secret (shown once, in the dialog) and the row the list keeps. The row is built
 * from `api_key` alone, so the secret cannot end up in the list.
 */
export function secretFromKey(created: CreatedApiKey): { secret: OneTimeSecret; row: ApiKeyRow } {
  const { key, api_key } = created
  return {
    secret: {
      kind: 'api_key',
      title: `API key "${api_key.name}"`,
      value: key,
      howTo: 'Send it as a bearer token. The service that receives it asks Treato ID whether it is valid.',
    },
    row: { ...api_key },
  }
}

export function secretFromCredential(created: CreatedCredential, app: MachineAppRow): { secret: OneTimeSecret; row: CredentialRow } {
  const { secret, credential } = created
  return {
    secret: {
      kind: 'machine_secret',
      title: `Secret for "${app.name}"`,
      value: secret,
      howTo: `Use it as the client_secret with client_id ${app.client_id} at the token endpoint (client_credentials grant).`,
    },
    row: { ...credential },
  }
}

// ── The registry page ───────────────────────────────────────────────

/**
 * Why a scope name is refused before it is sent, or null. The server's pattern: lowercase letters, digits and underscores,
 * the first segment starting with a letter, two to four segments joined by colons.
 */
export function scopeNameProblem(raw: string): string | null {
  const name = raw.trim()
  if (!name) return 'Give the scope a name.'
  if (!/^[a-z][a-z0-9_]*(:[a-z0-9_]+){1,3}$/.test(name)) {
    return 'Use lowercase words joined by colons, such as events:read (two to four parts).'
  }
  return null
}
