import { describe, expect, it } from 'vitest'
import { getClientConfig, identifierCopy } from './client-config'

describe('who can sign in with an email address', () => {
  it('the website and the clinic take a phone number or an email address', () => {
    for (const id of ['treato-website', 'treato-clinic']) {
      expect(getClientConfig(id).identifierType).toBe('both')
    }
  })
})

describe('the identifier field says what it takes', () => {
  it('a phone-only app never promises email', () => {
    expect(identifierCopy('phone')).toEqual({
      label: 'Phone number',
      placeholder: '10-digit mobile number',
      empty: 'Enter your phone number',
    })
  })
  it('an email-only app never promises a phone number', () => {
    expect(identifierCopy('email')).toEqual({
      label: 'Email address',
      placeholder: 'Email address',
      empty: 'Enter your email address',
    })
  })
  it('an app that takes both says both', () => {
    expect(identifierCopy('both')).toEqual({
      label: 'Phone number or email address',
      placeholder: 'Phone number or email',
      empty: 'Enter your phone number or email',
    })
  })
  it('every configured app gets copy that matches its type', () => {
    for (const id of ['treato-website', 'treato-clinic', 'treato-ads', 'treato-admin', 'treato-watch', '']) {
      const c = getClientConfig(id)
      const copy = identifierCopy(c.identifierType)
      expect(copy.label.toLowerCase().includes('email')).toBe(c.identifierType !== 'phone')
      expect(copy.label.toLowerCase().includes('phone')).toBe(c.identifierType !== 'email')
    }
  })
})
