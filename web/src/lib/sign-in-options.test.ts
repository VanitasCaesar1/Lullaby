import { describe, expect, it } from 'vitest'
import { DEFAULT_SIGN_IN_OPTIONS, identifierCopy, normalizePhone, signInOptions } from './sign-in-options'

const method = (identifier: string) => ({ identifier, magic_link: false })

describe('what the sign-in page offers', () => {
  it('keeps the defaults until the server answers', () => {
    expect(signInOptions(null)).toEqual(DEFAULT_SIGN_IN_OPTIONS)
    expect(DEFAULT_SIGN_IN_OPTIONS).toMatchObject({ identifierType: 'both', showSSO: false, showLDAP: false, showRegister: true })
  })
  it('asks for the identifiers the server signs in with', () => {
    expect(signInOptions({ sign_in: [method('email')] }).identifierType).toBe('email')
    expect(signInOptions({ sign_in: [method('username')] }).identifierType).toBe('email')
    expect(signInOptions({ sign_in: [method('phone')] }).identifierType).toBe('phone')
    expect(signInOptions({ sign_in: [method('phone'), method('email')] }).identifierType).toBe('both')
    expect(signInOptions({ sign_in: [] }).identifierType).toBe('both')
  })
  it('offers the directory sign-in only when the server has it on', () => {
    expect(signInOptions({ ldap_sign_in: true }).showLDAP).toBe(true)
    expect(signInOptions({ ldap_sign_in: false }).showLDAP).toBe(false)
    expect(signInOptions({}).showLDAP).toBe(false)
  })
})

describe('the identifier field says what it takes', () => {
  it('a phone-only page never promises email, and shows the country code', () => {
    const copy = identifierCopy('phone')
    expect(copy.label).toBe('Phone number')
    expect(copy.placeholder.startsWith('+')).toBe(true)
  })
  it('an email-only page never promises a phone number', () => {
    expect(identifierCopy('email')).toEqual({ label: 'Email address', placeholder: 'name@example.com', empty: 'Enter your email address' })
  })
  it('every type gets copy that matches it', () => {
    for (const type of ['phone', 'email', 'both'] as const) {
      const label = identifierCopy(type).label.toLowerCase()
      expect(label.includes('email')).toBe(type !== 'phone')
      expect(label.includes('phone')).toBe(type !== 'email')
    }
  })
})

describe('phone numbers carry their country code', () => {
  it('accepts any country, with spaces, dashes or brackets', () => {
    expect(normalizePhone('+1 (415) 555-0123')).toBe('+14155550123')
    expect(normalizePhone('+44 20 7946 0123')).toBe('+442079460123')
    expect(normalizePhone(' +4915123456789 ')).toBe('+4915123456789')
  })
  it('never guesses a country for bare digits', () => {
    expect(normalizePhone('4155550123')).toBeNull()
    expect(normalizePhone('+12')).toBeNull()
    expect(normalizePhone('+1234567890123456')).toBeNull()
    expect(normalizePhone('+1 415 abc')).toBeNull()
  })
})

describe('the SSO button and sign-up link', () => {
  it('offers SSO only when the server says so, and no sign-up link for a passwordless client', () => {
    expect(signInOptions({ sign_in: [{ identifier: 'email' }] }).showSSO).toBe(false)
    expect(signInOptions({ sign_in: [{ identifier: 'email' }], sso_button: true }).showSSO).toBe(true)
    expect(signInOptions({ sign_in: [{ identifier: 'email' }] }).showRegister).toBe(true)
    expect(signInOptions({ sign_in: [{ identifier: 'email' }], passwordless_sign_up: true }).showRegister).toBe(false)
  })
})
