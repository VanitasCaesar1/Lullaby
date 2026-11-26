import { describe, expect, it } from 'vitest'

import { ApiError } from '@/lib/api'
import { dryRunText, policyChange, policyChangeText, policyErrorText } from './orgPolicy'

describe('policyChange', () => {
  it('sends only the field that changes; the server keeps the rest', () => {
    expect(policyChange('enforce_sso', true)).toEqual({ enforce_sso: true })
    expect(policyChange('allow_password_login', false)).toEqual({ allow_password_login: false })
  })
})

describe('dryRunText', () => {
  it('counts the governed accounts and the stranded staff, then words each blocker', () => {
    const lines = dryRunText({
      changes: ['enforce_sso'],
      blockers: ['sso_not_tested', 'owner_stranded'],
      warnings: [],
      governed_accounts: 1,
      stranded_owners: 2,
      stranded_staff: 3,
    })
    expect(lines[0]).toMatch(/^1 account signs/)
    expect(lines[1]).toMatch(/^3 admins have/)
    expect(lines[2]).toMatch(/test sign-in/)
    expect(lines[3]).toMatch(/^2 owners have/)
  })

  it('says nothing for a change that governs nobody and meets nothing', () => {
    expect(dryRunText({ changes: [], blockers: [], warnings: [], governed_accounts: 0, stranded_owners: 0, stranded_staff: 0 })).toEqual([])
  })
})

describe('policyErrorText', () => {
  const refused = (status: number, body: unknown) => new ApiError(status, 'server words', body)

  it('says who may change it', () => {
    expect(policyErrorText(refused(403, { error: 'owner_required', message: 'x' }))).toMatch(/owner/)
  })

  it('counts the stranded owners', () => {
    const one = policyErrorText(refused(409, { error: 'owner_stranded', stranded_owners: 1 }))
    const two = policyErrorText(refused(409, { error: 'owner_stranded', stranded_owners: 2 }))
    expect(one).toMatch(/^1 owner has/)
    expect(two).toMatch(/^2 owners have/)
  })

  it('words the phase B refusals', () => {
    expect(policyErrorText(refused(409, { error: 'sso_not_live' }))).toMatch(/connection first/)
    expect(policyErrorText(refused(409, { error: 'no_live_link' }))).toMatch(/identity provider/)
    expect(policyErrorText(refused(409, { error: 'idp_mfa_unproven' }))).toMatch(/second factor/)
  })

  it('reads the default role refusal and passes other errors through', () => {
    expect(policyErrorText(refused(400, { error: 'invalid_default_role' }))).toMatch(/member role/)
    expect(policyErrorText(refused(500, { error: 'Internal error' }))).toBe('server words')
    expect(policyErrorText('odd')).toBe('Something went wrong. Try again.')
  })
})

describe('policyChangeText', () => {
  it('has a title, a body and a button for each change', () => {
    for (const field of ['enforce_sso', 'allow_password_login', 'auto_provision_users'] as const) {
      for (const value of [true, false]) {
        const t = policyChangeText(field, value)
        expect(t.title.length).toBeGreaterThan(0)
        expect(t.body.length).toBeGreaterThan(0)
        expect(t.confirm.length).toBeGreaterThan(0)
      }
    }
  })
})
