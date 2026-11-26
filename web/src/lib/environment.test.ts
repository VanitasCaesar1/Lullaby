import { describe, expect, it } from 'vitest'
import { documentTitle, environmentBadge, peerConsoleHref, peerLabel } from './environment'

describe('environment badge', () => {
  it('says DEV in warning and PROD in error', () => {
    expect(environmentBadge({ name: 'development' })).toMatchObject({ label: 'DEV', tone: 'warning' })
    expect(environmentBadge({ name: 'production' })).toMatchObject({ label: 'PROD', tone: 'error' })
  })

  it('prefixes the title on development only', () => {
    expect(documentTitle({ name: 'development' })).toBe('[DEV] Treato ID')
    expect(documentTitle({ name: 'production' })).toBe('Treato ID')
    expect(documentTitle(null)).toBe('Treato ID')
    expect(documentTitle({ name: 'development' }, 'Users')).toBe('[DEV] Users')
  })

  it('links to the peer console, adding /dashboard to a bare origin, https only', () => {
    expect(peerConsoleHref({ name: 'production', url: 'https://auth.treatoapp.com' })).toBe('https://auth.treatoapp.com/dashboard')
    expect(peerConsoleHref({ name: 'production', url: 'https://auth.treatoapp.com/' })).toBe('https://auth.treatoapp.com/dashboard')
    expect(peerConsoleHref({ name: 'development', url: 'https://devauth.treatoapp.com/dashboard/users' })).toBe(
      'https://devauth.treatoapp.com/dashboard/users',
    )
    expect(peerConsoleHref({ name: 'production', url: 'http://auth.treatoapp.com' })).toBeNull()
    expect(peerConsoleHref({ name: 'production', url: 'javascript:alert(1)' })).toBeNull()
    expect(peerConsoleHref(null)).toBeNull()
    expect(peerLabel({ name: 'production', url: 'https://x' })).toBe('Open production')
    expect(peerLabel({ name: 'development', url: 'https://x' })).toBe('Open DEV')
  })
})
