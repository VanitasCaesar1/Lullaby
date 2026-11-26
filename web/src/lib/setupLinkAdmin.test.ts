import { describe, expect, it } from 'vitest'

import { FACTOR_ONLY } from './stepUpPurposes'
import { ANCHORED_PURPOSES_IN_THE_UI, intentChoices, linkStatusCopy, expiryChoices, setupLinkUrlHint } from './setupLinkAdmin'

describe('setup_link_manage_is_factor_only', () => {
  it('is in the set of purposes a code to the phone or inbox cannot mint', () => {
    expect(FACTOR_ONLY.has('setup_link_manage')).toBe(true)
  })

  it('has every anchored purpose the UI mints beside it', () => {
    for (const purpose of ANCHORED_PURPOSES_IN_THE_UI) expect(FACTOR_ONLY.has(purpose)).toBe(true)
  })
})

describe('linkStatusCopy', () => {
  const base = { id: 'l1', contact_masked: 'i***@vendor.in', intents: ['domain', 'sso'], created_at: '2026-11-01T00:00:00Z', expires_at: '2026-11-08T00:00:00Z' }

  it('names the masked contact and the expiry for an active link', () => {
    const c = linkStatusCopy({ ...base, state: 'active' })
    expect(c.tone).toBe('positive')
    expect(c.title).toContain('i***@vendor.in')
    expect(c.detail).toMatch(/8 Nov/)
  })

  it('tells locked, expired and revoked apart', () => {
    expect(linkStatusCopy({ ...base, state: 'locked', locked_until: '2026-11-02T10:00:00Z' }).tone).toBe('warning')
    expect(linkStatusCopy({ ...base, state: 'locked', locked_until: '2026-11-02T10:00:00Z' }).detail).toMatch(/locked/i)
    expect(linkStatusCopy({ ...base, state: 'expired' }).tone).toBe('info')
    expect(linkStatusCopy({ ...base, state: 'expired' }).detail).toMatch(/issue a new/i)
  })

  it('reports progress in words and counts, no address', () => {
    const c = linkStatusCopy({
      ...base, state: 'active',
      progress: { domains: { added: 2, verified: 1, approved: 0 }, connection: 'submitted', directory: null },
    })
    expect(c.progress).toEqual(['Domains: 1 of 2 verified', 'Single sign-on: submitted for approval'])
  })

  it('counts the directory tokens the contact made, and says so when there is no directory yet', () => {
    const progress = { domains: { added: 0, verified: 0, approved: 0 }, connection: 'none' as const }
    const made = linkStatusCopy({ ...base, state: 'active', intents: ['scim'], progress: { ...progress, directory: { state: 'observing', tokens: 1 } } })
    expect(made.progress).toEqual(['Directory sync: 1 token made, watching only'])
    const two = linkStatusCopy({ ...base, state: 'active', intents: ['scim'], progress: { ...progress, directory: { state: 'observing', tokens: 2 } } })
    expect(two.progress).toEqual(['Directory sync: 2 tokens made, watching only'])
    const none = linkStatusCopy({ ...base, state: 'active', intents: ['scim'], progress: { ...progress, directory: null } })
    expect(none.progress).toEqual(['Directory sync: not started'])
  })

  it('has no progress line for an intent the link does not carry', () => {
    const c = linkStatusCopy({
      ...base, state: 'active', intents: ['domain'],
      progress: { domains: { added: 0, verified: 0, approved: 0 }, connection: 'none', directory: null },
    })
    expect(c.progress).toEqual(['Domains: none added yet'])
  })
})

describe('intentChoices', () => {
  it('offers exactly the intents the server says it serves, in a stable order, with a sentence each', () => {
    const choices = intentChoices(['sso', 'domain'])
    expect(choices.map((c) => c.id)).toEqual(['domain', 'sso'])
    for (const c of choices) expect(c.label.length).toBeGreaterThan(10)
  })

  it('offers nothing the server did not list (no scim while directory sync is off)', () => {
    expect(intentChoices(['domain']).map((c) => c.id)).toEqual(['domain'])
    expect(intentChoices(['domain', 'sso']).map((c) => c.id)).toEqual(['domain', 'sso'])
    expect(intentChoices(['domain', 'audit_stream']).map((c) => c.id)).toEqual(['domain'])
    expect(intentChoices([])).toEqual([])
  })

  it('offers directory sync last when the server lists it', () => {
    expect(intentChoices(['scim', 'sso', 'domain']).map((c) => c.id)).toEqual(['domain', 'sso', 'scim'])
  })
})

describe('expiryChoices', () => {
  it('runs from one to thirty days and defaults to seven', () => {
    const choices = expiryChoices()
    expect(choices.map((c) => c.days)).toEqual([1, 3, 7, 14, 30])
    expect(choices.filter((c) => c.default).map((c) => c.days)).toEqual([7])
  })
})

describe('setupLinkUrlHint', () => {
  it('says the link is in the mail and nowhere else', () => {
    expect(setupLinkUrlHint()).toMatch(/emailed/i)
    expect(setupLinkUrlHint()).not.toContain('tsl_')
  })
})
