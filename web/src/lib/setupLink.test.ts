import { describe, expect, it } from 'vitest'

import {
  SETUP_ERROR_CODES, otherTokensNote, parseSetupFragment, scimStepNote, scrubbedUrl, setupErrorText, stepsFor, testResultSummary, tokenSlots,
} from './setupLink'

const TOKEN = `tsl_${'A'.repeat(43)}`

describe('parseSetupFragment', () => {
  it('reads the token from the fragment', () => {
    expect(parseSetupFragment(`#t=${TOKEN}`)).toBe(TOKEN)
    expect(parseSetupFragment(`t=${TOKEN}`)).toBe(TOKEN)
    expect(parseSetupFragment(`#x=1&t=${TOKEN}`)).toBe(TOKEN)
  })

  it('accepts only the shape the server makes: tsl_ and 43 base64url characters', () => {
    for (const bad of ['', '#', '#t=', '#t=tsl_short', `#t=${TOKEN}x`, `#t=tsa_${'A'.repeat(43)}`, `#t=tsl_${'!'.repeat(43)}`, '#t=../../etc']) {
      expect(parseSetupFragment(bad)).toBeNull()
    }
    expect(parseSetupFragment(`#t=tsl_${'a-_Z09'.repeat(7)}a`)).not.toBeNull()
  })
})

describe('scrubbedUrl', () => {
  it('drops the fragment and keeps the path and query', () => {
    expect(scrubbedUrl({ pathname: '/org-setup', search: '', hash: `#t=${TOKEN}` })).toBe('/org-setup')
    expect(scrubbedUrl({ pathname: '/org-setup', search: '?a=1', hash: '#t=x' })).toBe('/org-setup?a=1')
    expect(scrubbedUrl({ pathname: '/org-setup/test', search: '', hash: '#test=abc' })).toBe('/org-setup/test')
  })

  it('never carries the token', () => {
    expect(scrubbedUrl({ pathname: '/org-setup', search: '', hash: `#t=${TOKEN}` })).not.toContain('tsl_')
  })
})

describe('setupErrorText', () => {
  // The codes the server's portal routes answer with (`setup_portal.rs`, `setup_limits.rs`, the middleware).
  const SERVER = [
    'setup_link_unavailable', 'setup_link_locked', 'setup_code_invalid', 'setup_session_required', 'setup_fresh_locked',
    'setup_rate_limited', 'setup_mail_unavailable', 'service_unavailable', 'origin_refused', 'intent_not_allowed',
    'setup_domain_limit', 'domain_not_removable', 'draft_version_required', 'draft_version_mismatch', 'draft_not_editing',
    'setup_link_test_draft_only', 'sso_test_budget', 'setup_fetch_daily_limit',
    'fresh_code_required', 'scim_unavailable', 'directory_not_observing', 'directory_exists', 'directory_not_found', 'token_limit', 'token_not_found',
    'setup_scim_token_limit',
  ]

  it('has its own words for every code the portal sends, none the general one', () => {
    const general = setupErrorText('nope')
    for (const code of SERVER) {
      expect(SETUP_ERROR_CODES).toContain(code)
      expect(setupErrorText(code)).not.toBe(general)
    }
  })

  it('reads an unknown, missing or inherited code as a general failure', () => {
    for (const code of ['nope', '', null, undefined, 'toString', '__proto__']) {
      expect(setupErrorText(code)).toBe('Something went wrong. Try again.')
    }
  })

  it('says a locked link locks for a while and a gone link needs a new one', () => {
    expect(setupErrorText('setup_link_locked')).toMatch(/locked/i)
    expect(setupErrorText('setup_link_unavailable')).toMatch(/ask .* new link/i)
  })
})

describe('stepsFor', () => {
  it('starts at the code and ends at finish, and shows only what the link allows', () => {
    expect(stepsFor(['domain', 'sso'])).toEqual(['code', 'domain', 'connection', 'test', 'submit', 'finish'])
    expect(stepsFor(['sso'])).toEqual(['code', 'connection', 'test', 'submit', 'finish'])
    expect(stepsFor(['domain'])).toEqual(['code', 'domain', 'finish'])
  })

  it('puts directory sync after the connection steps and before finish', () => {
    expect(stepsFor(['domain', 'sso', 'scim'])).toEqual(['code', 'domain', 'connection', 'test', 'submit', 'directory', 'finish'])
    expect(stepsFor(['scim', 'sso'])).toEqual(['code', 'connection', 'test', 'submit', 'directory', 'finish'])
    expect(stepsFor(['scim'])).toEqual(['code', 'directory', 'finish'])
  })

  it('keeps the order whatever order the server lists the intents in', () => {
    expect(stepsFor(['sso', 'domain'])).toEqual(stepsFor(['domain', 'sso']))
  })

  it('has no step for an intent it does not know or one the build does not serve', () => {
    expect(stepsFor(['audit_stream', 'members'])).toEqual(['code', 'finish'])
    expect(stepsFor([])).toEqual(['code', 'finish'])
  })
})

describe('scimStepNote', () => {
  it('says why the step cannot run when the environment has directory sync off', () => {
    expect(scimStepNote({ available: false })).toMatch(/not switched on/i)
  })

  it('says an owner has to make the token once the directory is no longer only watching', () => {
    expect(scimStepNote({ available: false, reason: 'directory_not_observing' })).toMatch(/ask an owner/i)
  })

  it('says nothing while the step can run', () => {
    expect(scimStepNote({ available: true, directory: null })).toBeNull()
  })
})

describe('otherTokensNote', () => {
  it('says nothing when no other token is live', () => {
    expect(otherTokensNote(0)).toBeNull()
  })

  it('says the others were made elsewhere, not by the owners (the page cannot know who made them)', () => {
    expect(otherTokensNote(1)).toBe('1 more token was made elsewhere; you cannot see or revoke it here.')
    expect(otherTokensNote(2)).toBe('2 more tokens were made elsewhere; you cannot see or revoke them here.')
    expect(otherTokensNote(2)).not.toMatch(/owner/i)
  })
})

describe('tokenSlots', () => {
  it('counts what is left of the two live tokens a directory holds', () => {
    expect(tokenSlots({ tokens: [], other_live_tokens: 0 })).toBe(2)
    expect(tokenSlots({ tokens: [{ revoked_at: null }], other_live_tokens: 0 })).toBe(1)
    expect(tokenSlots({ tokens: [{ revoked_at: null }], other_live_tokens: 1 })).toBe(0)
    expect(tokenSlots({ tokens: [{ revoked_at: '2026-11-02T00:00:00Z' }], other_live_tokens: 0 })).toBe(2)
    expect(tokenSlots({ tokens: [{ revoked_at: null }, { revoked_at: null }], other_live_tokens: 1 })).toBe(0)
  })
})

describe('testResultSummary for an encrypted assertion', () => {
  it('names the refused cipher for the IT contact', () => {
    expect(
      testResultSummary({ status: 'failed', reason: 'assertion_encryption_unsupported', encryption_algorithm: 'aes256-cbc', attributes: [] }),
    ).toMatch(/AES-256.*AES-128 only/)
    expect(testResultSummary({ status: 'failed', reason: 'assertion_decrypt_failed', attributes: [] })).toMatch(/could not decrypt/)
  })
})

describe('testResultSummary', () => {
  it('says a verified test in plain words and never claims a verdict', () => {
    const text = testResultSummary({ status: 'verified', email: 'a***@x.in', attributes: ['email', 'name'], idp_mfa: true })
    expect(text).toMatch(/worked/i)
    expect(text).toContain('a***@x.in')
    expect(text).toMatch(/2 attributes/)
    expect(text).toMatch(/more than one factor: yes/i)
    expect(text).not.toMatch(/would_/)
  })

  it('says a failed test and its reason without inventing one', () => {
    expect(testResultSummary({ status: 'failed', reason: 'draft_changed', attributes: [] })).toMatch(/saved settings changed/i)
    expect(testResultSummary({ status: 'failed', reason: 'something_new', attributes: [] })).toMatch(/did not work/i)
  })
})
