import { describe, expect, it } from 'vitest'

import { SSO_ERROR_CODES, ssoErrorFromHash, ssoErrorText } from './ssoErrors'

// The public codes of the server's `sso::public_sso_code` (design §A.0): the mapped ones and the new ones.
const SERVER_CODES = [
  'sso_invalid_state', 'sso_provider_error', 'sso_unavailable', 'sso_not_configured', 'sso_email_missing',
  'sso_domain_not_allowed', 'sso_email_unverified', 'sso_membership_suspended', 'sso_account_inactive',
  'sso_not_member', 'sso_not_provisioned', 'sso_deprovisioned', 'sso_link_unverified', 'sso_link_ambiguous',
  'sso_link_paused', 'sso_busy', 'idp_mfa_required', 'sso_session_org_bound', 'sso_not_for_health',
  'invalid_handoff', 'invalid_proof', 'proof_attempts_exceeded', 'proof_pending_expired', 'sso_required', 'sso_failed',
]

describe('ssoErrorText', () => {
  it('has its own text for every public code the server sends', () => {
    for (const code of SERVER_CODES) {
      expect(SSO_ERROR_CODES).toContain(code)
      if (code !== 'sso_failed') expect(ssoErrorText(code)).not.toBe(ssoErrorText('sso_failed'))
    }
  })

  it('reads an unknown, missing or inherited code as a general failure', () => {
    for (const code of ['nope', '', null, undefined, 'toString', '__proto__']) {
      expect(ssoErrorText(code)).toBe('Single sign-on did not work. Try again.')
    }
  })
})

describe('ssoErrorFromHash', () => {
  it('reads the code from the refusal fragment', () => {
    expect(ssoErrorFromHash('#e=sso_domain_not_allowed')).toBe('sso_domain_not_allowed')
    expect(ssoErrorFromHash('e=sso_busy')).toBe('sso_busy')
  })

  it('ignores anything that is not a code', () => {
    expect(ssoErrorFromHash('')).toBeNull()
    expect(ssoErrorFromHash('#h=abc')).toBeNull()
    expect(ssoErrorFromHash('#e=<script>')).toBeNull()
    expect(ssoErrorFromHash(`#e=${'a'.repeat(65)}`)).toBeNull()
  })
})
