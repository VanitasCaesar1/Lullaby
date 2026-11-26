import { describe, expect, it } from 'vitest'
import { brandVariables, onColor, parseBranding, safeColor, safeHttpsUrl } from './branding'

describe('an app branding answer', () => {
  it('is read as the page uses it', () => {
    const b = parseBranding({
      client_id: 'acme-web',
      name: ' Acme Web ',
      logo_url: 'https://acme.example/logo.svg',
      primary_color: '#0F766E',
      background_color: '#fff',
      accent_color: null,
      custom_css_url: 'https://acme.example/login.css',
      favicon_url: 'https://acme.example/favicon.png',
      login_message: 'Use your work account.',
      privacy_policy_url: 'https://acme.example/privacy',
      terms_url: 'https://acme.example/terms',
    })
    expect(b).toEqual({
      name: 'Acme Web',
      logoUrl: 'https://acme.example/logo.svg',
      primaryColor: '#0f766e',
      backgroundColor: '#ffffff',
      accentColor: null,
      customCssUrl: 'https://acme.example/login.css',
      faviconUrl: 'https://acme.example/favicon.png',
      loginMessage: 'Use your work account.',
      privacyPolicyUrl: 'https://acme.example/privacy',
      termsUrl: 'https://acme.example/terms',
    })
  })
  it('falls back to `client_name`, and to nothing, never to an id', () => {
    expect(parseBranding({ client_name: 'Acme TV' })?.name).toBe('Acme TV')
    expect(parseBranding({ client_id: 'x' })?.name).toBe('')
    expect(parseBranding(null)).toBeNull()
  })
  it('drops colours that are not hex and links that are not https', () => {
    expect(safeColor('red')).toBeNull()
    expect(safeColor('#12345')).toBeNull()
    expect(safeColor('#abc;background:url(x)')).toBeNull()
    expect(safeColor('#ABC')).toBe('#aabbcc')
    expect(safeHttpsUrl('http://acme.example/logo.png')).toBeNull()
    expect(safeHttpsUrl('javascript:alert(1)')).toBeNull()
    expect(safeHttpsUrl('data:image/svg+xml,<svg/>')).toBeNull()
    expect(safeHttpsUrl('/logo.png')).toBeNull()
    expect(safeHttpsUrl('https://acme.example/logo.png')).toBe('https://acme.example/logo.png')
  })
})

describe('the colours an app sets', () => {
  it('sets only what the app gave, with a readable label on its primary', () => {
    const b = parseBranding({ name: 'A', primary_color: '#0f766e' })
    expect(brandVariables(b)).toEqual({ '--primary-fill': '#0f766e', '--on-primary': '#ffffff' })
    expect(brandVariables(parseBranding({ name: 'A' }))).toEqual({})
    expect(brandVariables(null)).toEqual({})
  })
  it('puts dark text on a light primary and white on a dark one', () => {
    expect(onColor('#fde047')).toBe('#1a1a22')
    expect(onColor('#ffffff')).toBe('#1a1a22')
    expect(onColor('#1e293b')).toBe('#ffffff')
    expect(onColor('#5b5bd6')).toBe('#ffffff')
  })
  it('keeps the background and accent for the sign-in page', () => {
    expect(brandVariables(parseBranding({ name: 'A', background_color: '#f8fafc', accent_color: '#38bdf8' }))).toEqual({
      '--brand-canvas': '#f8fafc',
      '--brand-accent': '#38bdf8',
    })
  })
})
