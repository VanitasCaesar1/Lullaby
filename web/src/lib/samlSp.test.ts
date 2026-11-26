import { describe, expect, it } from 'vitest'

import { FACTOR_ONLY } from './stepUpPurposes'

import {
  ENCRYPTION_NOTE, nextKeyText, sloState, SLO_IDP_URL_MISSING_TEXT, spKeyDialog, spKeyErrorText, fingerprintDisplay, metadataFileName, signRequestsNote, spKeyPanel, spKeyProofPurpose, testReasonText,
  UNAVAILABLE_TEXT,
} from './samlSp'

describe('fingerprintDisplay', () => {
  it('prints 64 hex digits as upper-case pairs', () => {
    const hex = 'ab'.repeat(32)
    expect(fingerprintDisplay(hex)).toBe(Array(32).fill('AB').join(':'))
    expect(fingerprintDisplay(hex.toUpperCase())).toBe(fingerprintDisplay(hex))
  })

  it('shows nothing for anything else', () => {
    for (const bad of ['', null, undefined, 'abc', 'zz'.repeat(32), 'ab'.repeat(31), 'ab'.repeat(33)]) {
      expect(fingerprintDisplay(bad as string)).toBe('')
    }
  })
})

describe('the key panels', () => {
  it('maps the server state, and never offers prepare for a state it has not read', () => {
    expect(spKeyPanel({ status: 'ready' })).toBe('ready')
    expect(spKeyPanel({ status: 'none' })).toBe('prepare')
    expect(spKeyPanel({ status: 'unavailable' })).toBe('unavailable')
    expect(spKeyPanel({ status: 'unknown' })).toBe('unknown')
    expect(spKeyPanel(undefined)).toBe('unknown')
    expect(spKeyPanel(null)).toBe('unknown')
  })

  it('says why this server cannot hold a key, without a secret or a setting name', () => {
    expect(UNAVAILABLE_TEXT).toContain('cannot hold a signing key')
    expect(UNAVAILABLE_TEXT).not.toMatch(/SECRETS_MASTER_KEYS/)
  })
})

describe('signRequestsNote', () => {
  it('explains the switch in each state', () => {
    expect(signRequestsNote({ on: true, idpAsked: true, keyPanel: 'ready' })).toContain('asked for signed requests')
    expect(signRequestsNote({ on: true, keyPanel: 'ready' })).toContain('signed with this connection')
    expect(signRequestsNote({ on: false, keyPanel: 'ready' })).toMatch(/^Off\./)
    expect(signRequestsNote({ on: false, keyPanel: 'prepare' })).toContain('Prepare the connection first')
    expect(signRequestsNote({ on: false, keyPanel: 'unavailable' })).toContain('cannot hold')
  })
})

describe('test result reasons', () => {
  it('says AES-256 in the words the admin needs', () => {
    expect(testReasonText('assertion_encryption_unsupported', 'aes256-cbc')).toBe(
      'Your IdP encrypts with AES-256; Treato ID decrypts AES-128 only. Change the IdP\'s encryption algorithm or turn encryption off.',
    )
    expect(testReasonText('assertion_encryption_unsupported', 'aes256-gcm')).toContain('AES-256')
  })

  it('names the other refusals, and has a plain fallback for a name it does not know', () => {
    expect(testReasonText('assertion_encryption_unsupported', 'rsa-1_5')).toContain('RSA 1.5')
    expect(testReasonText('assertion_encryption_unsupported', 'oaep-digest-not-sha1')).toContain('SHA-1')
    expect(testReasonText('assertion_encryption_unsupported', 'rsa-oaep-xmlenc11')).toContain('XML Encryption 1.1')
    expect(testReasonText('assertion_encryption_unsupported', 'malformed-cipher-value')).toContain('malformed')
    expect(testReasonText('assertion_encryption_unsupported', 'something-new')).toContain('does not support')
    expect(testReasonText('assertion_encryption_unsupported', null)).toContain('does not support')
  })

  it('has a text for a decryption failure and none for other reasons', () => {
    expect(testReasonText('assertion_decrypt_failed')).toContain('could not decrypt')
    expect(testReasonText('verification_failed')).toBeNull()
    expect(testReasonText(null)).toBeNull()
  })

  it('never echoes the algorithm string it was given into the text', () => {
    const text = testReasonText('assertion_encryption_unsupported', '<script>alert(1)</script>')
    expect(text).not.toContain('<script>')
  })
})

describe('encryption note and file name', () => {
  it('says AES-128, RSA-OAEP and signing the response', () => {
    expect(ENCRYPTION_NOTE).toContain('AES-128')
    expect(ENCRYPTION_NOTE).toContain('RSA-OAEP')
    expect(ENCRYPTION_NOTE).toContain('sign the SAML response')
  })

  it('names the metadata file after the slug and nothing unsafe', () => {
    expect(metadataFileName('apollo-hospitals')).toBe('treato-id-apollo-hospitals-saml-metadata.xml')
    expect(metadataFileName('Weird/../Slug')).toBe('treato-id-weird----slug-saml-metadata.xml')
  })
})

describe('the SP key purpose', () => {
  it('is factor-only, so a dialog never offers an e-mailed code for it', () => {
    expect(FACTOR_ONLY.has('sso_sp_key_change')).toBe(true)
    // The platform admin's console purpose is not an anchored one.
    expect(FACTOR_ONLY.has('console_org_sp_key_change' as never)).toBe(false)
  })
})

describe('single logout state', () => {
  it('needs the key first, then asks for the IdP logout URL, then is ready', () => {
    expect(sloState('prepare', 'https://idp.example/slo')).toBe('needs_key')
    expect(sloState('unavailable', null)).toBe('needs_key')
    expect(sloState('unknown', null)).toBe('needs_key')
    expect(sloState('ready', null)).toBe('idp_url_missing')
    expect(sloState('ready', '   ')).toBe('idp_url_missing')
    expect(sloState('ready', 'https://idp.example/slo')).toBe('ready')
  })

  it('says what the missing URL costs and what it does not', () => {
    expect(SLO_IDP_URL_MISSING_TEXT).toContain('ends sessions on a signed logout request')
    expect(SLO_IDP_URL_MISSING_TEXT).toContain('cannot answer')
  })
})

describe('the SP key dialogs', () => {
  it('keep "SP key" apart from "IdP key" and never mention a secret', () => {
    for (const action of ['rotate', 'promote', 'cancel', 'revoke'] as const) {
      const d = spKeyDialog(action)
      expect(d.title).toContain('SP key')
      expect(`${d.title} ${d.body}`).not.toMatch(/PRIVATE|BEGIN/)
    }
    expect(spKeyDialog('revoke').body).toContain('IdP key')
  })

  it('marks only the revoke as dangerous and names the seven days of the switch', () => {
    expect(spKeyDialog('revoke').danger).toBe(true)
    for (const action of ['rotate', 'promote', 'cancel'] as const) expect(spKeyDialog(action).danger).toBe(false)
    expect(spKeyDialog('promote').body).toContain('seven days')
  })

  it('words a waiting key and the refusals', () => {
    expect(nextKeyText(null)).toBeNull()
    expect(nextKeyText({ certificate_sha256: 'ab'.repeat(32) })).toContain('A new SP key is published (AB:AB')
    expect(spKeyErrorText('retired_key_pending')).toContain('seven days')
    expect(spKeyErrorText('next_key_exists')).toContain('already published')
    expect(spKeyErrorText('anything_else')).toBeNull()
    expect(spKeyErrorText(null)).toBeNull()
  })
})

describe('the proof an SP key change is confirmed with', () => {
  it('follows the actor the server named, never who the primary owner is', () => {
    expect(spKeyProofPurpose('owner')).toBe('sso_sp_key_change')
    expect(spKeyProofPurpose('platform_admin')).toBe('console_org_sp_key_change')
  })
})
