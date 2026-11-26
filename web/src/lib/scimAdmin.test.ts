import { describe, expect, it } from 'vitest'

import { ApiError } from '@/lib/api'
import { FACTOR_ONLY } from './stepUpPurposes'
import {
  ANCHORED_PURPOSES_IN_THE_UI, MAX_LIVE_TOKENS, TOKEN_ONCE_NOTE, attentionLines, directoryUnavailable, errorLine,
  linkStateLabel, liveTokens, noDirectoryYet, stateCopy, tokenLine, type DirectoryToken,
} from './scimAdmin'

describe('the three directory purposes are factor-only', () => {
  it('has every anchored purpose the UI mints beside it', () => {
    for (const purpose of ANCHORED_PURPOSES_IN_THE_UI) expect(FACTOR_ONLY.has(purpose)).toBe(true)
    for (const purpose of ['scim_manage', 'scim_authority', 'scim_group_map'] as const) expect(FACTOR_ONLY.has(purpose)).toBe(true)
  })
})

describe('stateCopy', () => {
  it('says what each state does to people, in plain words', () => {
    expect(stateCopy('observing', null).tone).toBe('info')
    expect(stateCopy('observing', null).detail).toMatch(/nothing changes/i)
    expect(stateCopy('authoritative', null).tone).toBe('positive')
    expect(stateCopy('authoritative', null).detail).toMatch(/cannot sign in/i)
    const paused = stateCopy('paused', 'authoritative')
    expect(paused.tone).toBe('warning')
    expect(paused.detail).toMatch(/authoritative when it resumes/)
  })
})

describe('linkStateLabel', () => {
  it('has a distinct label for each of the six states and a warning only for a conflict', () => {
    const states = ['pending_create', 'created', 'linked', 'pending_link', 'unlinked', 'conflict'] as const
    const labels = states.map((s) => linkStateLabel(s).label)
    expect(new Set(labels).size).toBe(6)
    expect(states.filter((s) => linkStateLabel(s).tone === 'warning')).toEqual(['conflict'])
    for (const s of states) expect(linkStateLabel(s).hint.length).toBeGreaterThan(20)
  })
})

describe('attentionLines', () => {
  const counts = { users: 9, active: 9, groups: 1, pending_create: 0, created: 0, linked: 0, pending_link: 0, unlinked: 0, conflict: 0 }

  it('is empty when nothing needs the owner', () => {
    expect(attentionLines({ counts, queue: { pending: 4, failed: 0 } })).toEqual([])
  })

  it('counts the people who need a look, with the right number agreement', () => {
    const lines = attentionLines({ counts: { ...counts, conflict: 1, unlinked: 2, pending_link: 3 }, queue: { pending: 0, failed: 1 } })
    expect(lines).toEqual([
      '1 person needs a look: their address belongs to an unverified or shared account.',
      '2 people have no address on an approved domain, so they get no seat.',
      '3 people are waiting to confirm an existing account.',
      '1 seat change could not be made. Lullaby tries again once a day.',
    ])
  })
})

describe('tokens', () => {
  const t = (over: Partial<DirectoryToken>): DirectoryToken => ({ id: 'a', label: 'Entra', created_at: '2026-11-01T00:00:00Z', last_used_at: null, revoked_at: null, ...over })

  it('names a token by its label and use, never a secret', () => {
    expect(tokenLine(t({}))).toBe('Entra, not used yet')
    expect(tokenLine(t({ last_used_at: '2026-11-02T08:00:00Z' }))).toBe('Entra, last used 2 Nov')
    expect(tokenLine(t({ label: null, revoked_at: '2026-11-02T08:00:00Z' }))).toBe('Token, revoked')
  })

  it('counts only the live ones against the cap of two', () => {
    expect(MAX_LIVE_TOKENS).toBe(2)
    expect(liveTokens([t({}), t({ id: 'b', revoked_at: '2026-11-02T00:00:00Z' }), t({ id: 'c' })])).toHaveLength(2)
  })

  it('tells the owner a token is shown once', () => {
    expect(TOKEN_ONCE_NOTE).toMatch(/shown once/)
    expect(TOKEN_ONCE_NOTE).not.toContain('tscim_')
  })
})

describe('errorLine', () => {
  it('drops the directory id and keeps the method, status and kind', () => {
    expect(errorLine({ at: 'x', method: 'POST', route: '/scim/v2/:directory_id/Users', status: 409, scim_type: 'uniqueness', detail: null })).toBe('POST /Users: 409 uniqueness')
    expect(errorLine({ at: 'x', method: 'GET', route: '/scim/v2/:directory_id', status: 404, scim_type: null, detail: null })).toBe('GET /: 404')
  })
})

describe('what the server says when there is nothing to show', () => {
  it('hides the card on 409 scim_unavailable only', () => {
    expect(directoryUnavailable(new ApiError(409, 'Directory sync is not available yet', { error: 'scim_unavailable' }))).toBe(true)
    expect(directoryUnavailable(new ApiError(409, 'x', { error: 'token_limit' }))).toBe(false)
    expect(directoryUnavailable(new ApiError(500, 'x', { error: 'scim_unavailable' }))).toBe(false)
    expect(directoryUnavailable(new Error('x'))).toBe(false)
  })

  it('shows the set-up state on 404 directory_not_found only', () => {
    expect(noDirectoryYet(new ApiError(404, 'x', { error: 'directory_not_found' }))).toBe(true)
    expect(noDirectoryYet(new ApiError(404, 'x', { error: 'organization_not_found' }))).toBe(false)
  })
})
