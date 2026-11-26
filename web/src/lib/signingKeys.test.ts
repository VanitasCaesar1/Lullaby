import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  ageWarning, keyRows, keyStatusTag, REVOKE_PURPOSE, revokeBlock, revokeConsequence, revokeRequest, ROTATE_PURPOSE,
  rotateBlock, type SigningKeyRow, type SigningKeysResponse,
} from './signingKeys'

const NOW = new Date('2026-11-01T12:00:00Z')

function key(over: Partial<SigningKeyRow> & { kid: string; status: SigningKeyRow['status'] }): SigningKeyRow {
  return {
    age_days: 10, created_at: '2026-10-22T12:00:00Z', created_by: null, activate_at: null, activated_at: null,
    retired_at: null, verify_until: null, revoked_at: null, revoked_reason: null, ...over,
  }
}

function response(keys: SigningKeyRow[], over: Partial<SigningKeysResponse> = {}): SigningKeysResponse {
  return { keys, rotation_available: true, revoke_enabled: true, age_warning_days: 180, activation_delay_secs: 1800, ...over }
}

const active = key({ kid: 'cef5802eda51f8ff', status: 'active', age_days: 200, activated_at: '2026-04-15T12:00:00Z' })
const pending = key({ kid: '1111111111111111', status: 'pending', activate_at: '2026-11-01T12:23:00Z' })
const retired = key({ kid: '2222222222222222', status: 'retired', verify_until: '2026-11-01T12:30:00Z', retired_at: '2026-11-01T11:00:00Z' })
const revoked = key({ kid: '3333333333333333', status: 'revoked', revoked_at: '2026-10-30T09:00:00Z', revoked_reason: 'leaked backup' })

describe('the key list', () => {
  it('lists every key in the order the server sent, each with its state and what it means', () => {
    const rows = keyRows(response([active, pending, retired, revoked]), NOW)
    expect(rows.map((r) => r.kid)).toEqual([active.kid, pending.kid, retired.kid, revoked.kid])
    expect(rows.map((r) => r.tag.label)).toEqual(['Active', 'Pending', 'Retired', 'Revoked'])
    expect(rows[0].detail).toContain('Signs every token')
    expect(rows[1].detail).toContain('Goes live in 23 min')
    expect(rows[2].detail).toContain('verifies until')
    expect(rows[3].detail).toContain('leaked backup')
    expect(rows.map((r) => r.revocable)).toEqual([true, true, true, false])
  })

  it('never shows key material: a row carries only the fields the server lists', () => {
    const rows = keyRows(response([active]), NOW)
    expect(JSON.stringify(rows)).not.toMatch(/PRIVATE|private|sealed|v1\./)
  })

  it('tags each status, and an unknown one is neutral', () => {
    expect(keyStatusTag('active')).toMatchObject({ label: 'Active', tone: 'positive' })
    expect(keyStatusTag('pending').tone).toBe('blue')
    expect(keyStatusTag('revoked').tone).toBe('error')
    expect(keyStatusTag('unknown')).toMatchObject({ label: 'Unknown', tone: 'neutral' })
  })
})

describe('the 180-day warning', () => {
  it('renders for an active key older than the server threshold', () => {
    const w = ageWarning(response([active]))
    expect(w).toMatchObject({ kid: active.kid, ageDays: 200, thresholdDays: 180 })
    expect(w?.text).toContain('200 days')
  })

  it('does not render at or under the threshold, for other keys, or without an active key', () => {
    expect(ageWarning(response([{ ...active, age_days: 180 }]))).toBeNull()
    expect(ageWarning(response([{ ...active, age_days: 179 }]))).toBeNull()
    expect(ageWarning(response([{ ...retired, age_days: 400 }]))).toBeNull()
    expect(ageWarning(response([]))).toBeNull()
  })

  it('falls back to 180 days when the server sends no threshold', () => {
    const res = { ...response([{ ...active, age_days: 181 }]), age_warning_days: undefined as unknown as number }
    expect(ageWarning(res)?.thresholdDays).toBe(180)
  })
})

describe('rotate', () => {
  it('asks for a step-up proof of its own purpose, in the page', () => {
    expect(ROTATE_PURPOSE).toBe('console_signing_key_rotate')
    expect(REVOKE_PURPOSE).toBe('console_signing_key_revoke')
    const page = readFileSync(new URL('../pages/dashboard/SigningKeys.tsx', import.meta.url), 'utf8')
    expect(page).toContain('stepUp={ROTATE_PURPOSE}')
    expect(page).toContain('stepUp={REVOKE_PURPOSE}')
  })

  it('is blocked for a non-owner, without master keys, and while one is pending', () => {
    expect(rotateBlock(response([active]), true)).toBeNull()
    expect(rotateBlock(response([active]), false)).toMatch(/Owner/)
    expect(rotateBlock(response([active], { rotation_available: false }), true)).toMatch(/SECRETS_MASTER_KEYS/)
    expect(rotateBlock(response([active, pending]), true)).toMatch(/waiting/)
  })
})

describe('revoke', () => {
  it('is possible for pending, active and retired keys only, and only for an owner', () => {
    const res = response([active, pending, retired, revoked])
    expect(revokeBlock(res, active, true)).toBeNull()
    expect(revokeBlock(res, pending, true)).toBeNull()
    expect(revokeBlock(res, retired, true)).toBeNull()
    expect(revokeBlock(res, revoked, true)).toMatch(/already/)
    expect(revokeBlock(res, active, false)).toMatch(/Owner/)
  })

  it('is held back where the server says revoking is not enabled (production, D19)', () => {
    expect(revokeBlock(response([active], { revoke_enabled: false }), active, true)).toMatch(/not enabled/)
  })

  it('always asks for a replacement when it revokes the active key, and never otherwise', () => {
    expect(revokeRequest(active, '  leaked  ')).toEqual({ ok: true, body: { reason: 'leaked', replace: true } })
    expect(revokeRequest(pending, 'unneeded')).toEqual({ ok: true, body: { reason: 'unneeded', replace: false } })
  })

  it('refuses an empty or over-long reason before a proof is spent', () => {
    expect(revokeRequest(active, '   ')).toMatchObject({ ok: false })
    expect(revokeRequest(active, 'x'.repeat(501))).toMatchObject({ ok: false })
    expect(revokeRequest(active, 'x'.repeat(500))).toMatchObject({ ok: true })
  })

  it('says what happens next: the pending key takes over, or a new one is made at once', () => {
    const withPending = revokeConsequence(response([active, pending]), active)
    expect(withPending).toContain(pending.kid)
    const emergency = revokeConsequence(response([active]), active)
    expect(emergency).toMatch(/new key/)
    expect(emergency).toMatch(/restart backendgo and treato-chat/)
    expect(revokeConsequence(response([active, pending]), pending)).toMatch(/no replacement/)
  })
})
