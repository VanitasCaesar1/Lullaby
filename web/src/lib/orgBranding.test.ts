import { describe, expect, it } from 'vitest'
import { formOf, orgBrandingRequest } from './orgBranding'

describe('organization branding form', () => {
  it('sends only the filled fields, trimmed', () => {
    const form = formOf({ primary_color: '#7c2d12' })
    form.logo_url = ' https://cdn.globex.example/logo.svg '
    expect(orgBrandingRequest(form)).toEqual({
      ok: true,
      settings: { primary_color: '#7c2d12', logo_url: 'https://cdn.globex.example/logo.svg' },
    })
    expect(orgBrandingRequest(formOf(undefined))).toEqual({ ok: true, settings: {} })
  })

  it('refuses a colour, a link or a message the server would refuse', () => {
    expect(orgBrandingRequest({ ...formOf({}), primary_color: 'red' }).ok).toBe(false)
    expect(orgBrandingRequest({ ...formOf({}), logo_url: 'http://x.example/logo.png' }).ok).toBe(false)
    expect(orgBrandingRequest({ ...formOf({}), support_url: 'javascript:alert(1)' }).ok).toBe(false)
    expect(orgBrandingRequest({ ...formOf({}), login_message: 'x'.repeat(281) }).ok).toBe(false)
  })
})
