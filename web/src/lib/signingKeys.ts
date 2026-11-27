/**
 * Signing keys in the console. The page (`pages/dashboard/SigningKeys.tsx`) is thin: what a key
 * row says, when the age warning shows, what blocks a rotate or a revoke, and what a revoke sends all live here, so
 * they are tested without a DOM. Server side: `crates/api/src/handlers/signing_keys.rs`.
 *
 * Rotating publishes a new key as `pending`; it signs 30 minutes later, once verifiers have fetched it. Revoking
 * wipes a key at once. The active key is revoked only with a replacement (the pending key, else a new one made at
 * once). Both writes need the console Owner role and a step-up proof of their own purpose.
 */
import type { TagTone } from '@/components/soft/soft-kit'
import type { StepUpPurpose } from '@/lib/api/console'
import { getLocale } from '@/lib/i18n'

export const ROTATE_PURPOSE: StepUpPurpose = 'console_signing_key_rotate'
export const REVOKE_PURPOSE: StepUpPurpose = 'console_signing_key_revoke'

/** The warning threshold when the server sends none (design Q6: rotation is manual, warned at 180 days). */
export const DEFAULT_AGE_WARNING_DAYS = 180
/** The server's cap on a revoke reason. */
export const MAX_REASON_CHARS = 500

export type KeyStatus = 'pending' | 'active' | 'retired' | 'expired' | 'revoked' | 'unknown'

/** One key as `GET /admin/signing-keys` lists it. There is no key material in it, sealed or not. */
export interface SigningKeyRow {
  kid: string
  status: KeyStatus
  /** Whole days since the row was created (for the first key, since it was imported into the table). */
  age_days: number
  created_at: string
  created_by: string | null
  activate_at: string | null
  activated_at: string | null
  retired_at: string | null
  verify_until: string | null
  revoked_at: string | null
  revoked_reason: string | null
}

export interface SigningKeysResponse {
  keys: SigningKeyRow[]
  /** False without SECRETS_MASTER_KEYS: rotate and revoke answer 409. */
  rotation_available: boolean
  /** False on production until SIGNING_KEY_REVOKE_ENABLED=1. */
  revoke_enabled: boolean
  age_warning_days: number
  activation_delay_secs: number
}

export interface RevokeBody {
  reason: string
  replace: boolean
}

export function keyStatusTag(status: KeyStatus): { label: string; tone: TagTone } {
  switch (status) {
    case 'active': return { label: 'Active', tone: 'positive' }
    case 'pending': return { label: 'Pending', tone: 'blue' }
    case 'retired': return { label: 'Retired', tone: 'neutral' }
    case 'expired': return { label: 'Expired', tone: 'neutral' }
    case 'revoked': return { label: 'Revoked', tone: 'error' }
    default: return { label: 'Unknown', tone: 'neutral' }
  }
}

const REVOCABLE: KeyStatus[] = ['pending', 'active', 'retired']

function date(iso: string): string {
  return new Date(iso).toLocaleString(getLocale(), { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
}

/** "Goes live in 23 min" for a pending key (it signs once the promotion task finds it due, within a minute after). */
function goesLive(activateAt: string | null, now: Date): string {
  if (!activateAt) return 'Goes live soon'
  const mins = Math.ceil((new Date(activateAt).getTime() - now.getTime()) / 60000)
  if (mins <= 0) return 'Goes live within a minute'
  if (mins < 60) return `Goes live in ${mins} min`
  const hours = Math.floor(mins / 60)
  return `Goes live in ${hours} h ${mins % 60} min`
}

export interface KeyRowView {
  kid: string
  tag: { label: string; tone: TagTone }
  /** One quiet line: what this key does now. */
  detail: string
  ageDays: number
  revocable: boolean
}

/** The rows the page draws, in the server's order (the active key first). */
export function keyRows(res: SigningKeysResponse, now: Date = new Date()): KeyRowView[] {
  return res.keys.map((k) => {
    let detail: string
    switch (k.status) {
      case 'active':
        detail = `Signs every token${k.activated_at ? `, since ${date(k.activated_at)}` : ''}`
        break
      case 'pending':
        detail = `${goesLive(k.activate_at, now)}. Already published, so verifiers can fetch it first`
        break
      case 'retired':
        detail = k.verify_until ? `Stopped signing; verifies until ${date(k.verify_until)}` : 'Stopped signing'
        break
      case 'expired':
        detail = 'Out of the key set; its private half is wiped'
        break
      case 'revoked':
        detail = `Revoked${k.revoked_at ? ` ${date(k.revoked_at)}` : ''}${k.revoked_reason ? `: ${k.revoked_reason}` : ''}`
        break
      default:
        detail = "A state this console doesn't know; never trusted"
    }
    return { kid: k.kid, tag: keyStatusTag(k.status), detail, ageDays: k.age_days, revocable: REVOCABLE.includes(k.status) }
  })
}

/** The warning for an active key older than the threshold (180 days), or null. */
export function ageWarning(res: SigningKeysResponse): { kid: string; ageDays: number; thresholdDays: number; text: string } | null {
  const thresholdDays = res.age_warning_days > 0 ? res.age_warning_days : DEFAULT_AGE_WARNING_DAYS
  const active = res.keys.find((k) => k.status === 'active')
  if (!active || active.age_days <= thresholdDays) return null
  return {
    kid: active.kid,
    ageDays: active.age_days,
    thresholdDays,
    text: `The active key is ${active.age_days} days old. Rotate it: a new key is published first, then signs 30 minutes later.`,
  }
}

/** Why Rotate is not offered, or null when it is. */
export function rotateBlock(res: SigningKeysResponse, isOwner: boolean): string | null {
  if (!isOwner) return 'Only an Owner can rotate the signing key.'
  if (!res.rotation_available) return "SECRETS_MASTER_KEYS isn't set, so signing keys aren't stored and can't be rotated."
  if (res.keys.some((k) => k.status === 'pending')) return 'A new key is already waiting to become active.'
  return null
}

/** Why Revoke is not offered for `key`, or null when it is. */
export function revokeBlock(res: SigningKeysResponse, key: SigningKeyRow, isOwner: boolean): string | null {
  if (!REVOCABLE.includes(key.status)) return 'This key is already expired or revoked.'
  if (!isOwner) return 'Only an Owner can revoke a signing key.'
  if (!res.rotation_available) return "SECRETS_MASTER_KEYS isn't set, so signing keys can't be changed."
  if (!res.revoke_enabled) return "Revoking isn't enabled on this deployment yet."
  return null
}

/** What a revoke of `key` will do, for the dialog. */
export function revokeConsequence(res: SigningKeysResponse, key: SigningKeyRow): string {
  if (key.status !== 'active') {
    return 'The key is removed from the published set and its private half is wiped. There is no replacement: the active key keeps signing.'
  }
  const pending = res.keys.find((k) => k.status === 'pending')
  if (pending) {
    return `The key is removed at once and the pending key ${pending.kid} becomes the signer now, without waiting out its 30 minutes. Tokens the revoked key signed stop verifying here within seconds.`
  }
  return 'No key is pending, so a new key is made and starts signing at once. A verifier that fetched the key set in the last 30 seconds refuses the new key until its window ends, and a service that caches the key set can trust the revoked key for minutes: restart such services after an emergency revoke.'
}

/** The body of a revoke, or why it is refused (checked before a proof is spent). The active key always asks for a replacement. */
export function revokeRequest(key: SigningKeyRow, reason: string): { ok: true; body: RevokeBody } | { ok: false; error: string } {
  const trimmed = reason.trim()
  if (!trimmed) return { ok: false, error: "Give a reason. It's kept in the audit log." }
  if (trimmed.length > MAX_REASON_CHARS) return { ok: false, error: `Keep the reason to ${MAX_REASON_CHARS} characters.` }
  return { ok: true, body: { reason: trimmed, replace: key.status === 'active' } }
}
