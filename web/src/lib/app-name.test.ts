import { describe, expect, it } from 'vitest'
import { brandingName } from './app-name'
import { getClientConfig, isClinicClient } from './client-config'

describe('brandingName', () => {
  it('reads the real answer, `name`', () => {
    expect(brandingName({ client_id: 'treato-clinic-desktop', name: 'Treato Clinic Desktop' })).toBe('Treato Clinic Desktop')
  })
  it('falls back to `client_name`, and to nothing, never to an id', () => {
    expect(brandingName({ client_name: 'Treato TV' })).toBe('Treato TV')
    expect(brandingName({ client_id: 'x' })).toBe('')
    expect(brandingName(null)).toBe('')
  })
})

describe('client config for the sign-in page', () => {
  it('gives an unknown client no name of its own and no directory sign-in', () => {
    const c = getClientConfig('treato-clinic-desktop')
    expect(c.appName).toBe('')
    expect(c.showLDAP).toBe(false)
  })
  it('names only the clinic apps as clinic', () => {
    expect(isClinicClient('treato-clinic')).toBe(true)
    expect(isClinicClient('treato-clinic-desktop')).toBe(true)
    expect(isClinicClient('treato-health')).toBe(false)
    expect(isClinicClient('')).toBe(false)
  })
})
