import { describe, expect, it } from 'vitest'

import { openAppLink } from './ssoApp'

describe('openAppLink', () => {
  it('links to the origin of the app, labelled with its name', () => {
    expect(openAppLink({ name: 'Clinic OS', url: 'https://clinic.treatoapp.com' })).toEqual({
      label: 'Open Clinic OS',
      href: 'https://clinic.treatoapp.com',
    })
    // Whatever came after the origin is dropped.
    expect(openAppLink({ name: ' Clinic OS ', url: 'https://clinic.treatoapp.com/auth/callback?x=1#y' })).toEqual({
      label: 'Open Clinic OS',
      href: 'https://clinic.treatoapp.com',
    })
    expect(openAppLink({ name: 'Local', url: 'http://localhost:3010/callback' })?.href).toBe('http://localhost:3010')
  })

  it('shows nothing when there is no app', () => {
    for (const app of [null, undefined]) expect(openAppLink(app)).toBeNull()
  })

  it('shows nothing for an address that is not http or https, or a name that is blank or too long', () => {
    for (const url of ['javascript:alert(1)', 'data:text/html,x', 'ftp://files.example', 'treato://open', '/relative', '', 'not a url']) {
      expect(openAppLink({ name: 'App', url }), url).toBeNull()
    }
    expect(openAppLink({ name: '   ', url: 'https://app.example' })).toBeNull()
    expect(openAppLink({ name: '', url: 'https://app.example' })).toBeNull()
    expect(openAppLink({ name: 'x'.repeat(81), url: 'https://app.example' })).toBeNull()
  })
})
