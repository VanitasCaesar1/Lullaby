/**
 * Management keys: the admin API's bearer credentials (`lsa_...`), for scripts and infrastructure as code. The rules
 * the page follows, kept here so they are tested without a DOM. Server side: `crates/api/src/handlers/management_keys.rs`
 * and `crates/api/src/management_keys.rs`; docs: `site/content/docs/operations/management-api.mdx`.
 */
import type { StepUpPurpose } from '@/lib/api/console'

export const CREATE_PURPOSE: StepUpPurpose = 'console_management_key_change'
export const MAX_NAME_CHARS = 100
export const DEFAULT_DAYS = 90
export const MAX_DAYS = 365
export const EXPIRY_OPTIONS: { id: string; label: string }[] = [
  { id: '7', label: '7 days' },
  { id: '30', label: '30 days' },
  { id: '90', label: '90 days' },
  { id: '180', label: '180 days' },
  { id: '365', label: '1 year' },
]

export interface ManagementKeyRow {
  id: string
  display: string
  name: string
  scopes: string[]
  status: 'active' | 'expired' | 'revoked'
  created_by: string
  created_at: string
  expires_at: string
  last_used_at: string | null
  revoked_at: string | null
  revoked_by: string | null
}

export interface ManagementScope {
  scope: string
  description: string
}

export interface ManagementKeyList {
  keys: ManagementKeyRow[]
  scopes: ManagementScope[]
}

export interface CreatedManagementKey {
  key: string
  management_key: ManagementKeyRow
}

export interface CreateBody {
  name: string
  scopes: string[]
  expires_in_days: number
}

/** The body to send, or why the form cannot be sent. */
export function createRequest(name: string, scopes: string[], days: string):
  { ok: true; body: CreateBody } | { ok: false; error: string } {
  const trimmed = name.trim()
  if (!trimmed) return { ok: false, error: 'Name the key: what is it for?' }
  if (trimmed.length > MAX_NAME_CHARS) return { ok: false, error: `The name is longer than ${MAX_NAME_CHARS} characters.` }
  if (scopes.length === 0) return { ok: false, error: 'Choose at least one scope.' }
  const n = Number(days)
  if (!Number.isInteger(n) || n < 1 || n > MAX_DAYS) return { ok: false, error: `A key lasts 1 to ${MAX_DAYS} days.` }
  return { ok: true, body: { name: trimmed, scopes: [...scopes], expires_in_days: n } }
}

/** Add or remove a scope, keeping the server's order. */
export function toggleScope(all: ManagementScope[], chosen: string[], scope: string): string[] {
  const next = chosen.includes(scope) ? chosen.filter((s) => s !== scope) : [...chosen, scope]
  return all.map((s) => s.scope).filter((s) => next.includes(s))
}

/** Live keys first (newest first), then the rest. */
export function sortKeys(keys: ManagementKeyRow[]): ManagementKeyRow[] {
  const rank = (k: ManagementKeyRow) => (k.status === 'active' ? 0 : 1)
  return [...keys].sort((a, b) => rank(a) - rank(b) || b.created_at.localeCompare(a.created_at))
}

export function statusTag(k: ManagementKeyRow): { label: string; tone: 'positive' | 'neutral' | 'error' } {
  if (k.status === 'active') return { label: 'Active', tone: 'positive' }
  if (k.status === 'expired') return { label: 'Expired', tone: 'neutral' }
  return { label: 'Revoked', tone: 'error' }
}
