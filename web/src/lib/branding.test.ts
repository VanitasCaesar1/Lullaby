// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import {
  brandText, contrast, contrastWarnings, darkVariant, DEFAULT_BRAND, frameVars, knownBrand, onColor, parseBrand,
  readInjected, resetBrandCache, safeColor, safeHttpsUrl, safeImageUrl,
} from './branding'

const ASSET = `/branding/assets/${'a'.repeat(64)}.png`

const ACME = {
  product_name: 'Acme',
  display_name: 'Acme Notes',
  client_id: 'notes',
  app_name: 'Acme Notes',
  logo_url: ASSET,
  logo_dark_url: 'https://cdn.acme.example/logo-dark.svg',
  icon_url: 'javascript:alert(1)',
  colors: { primary: '#0B1F4D', on_primary: '#ffffff', primary_dark: '#5a6c9a', on_primary_dark: '#ffffff', background: '#f8fafc' },
  layout: 'split',
  corners: 'pill',
  font: 'serif',
  font_stack: 'ignored',
  button_style: 'soft',
  color_scheme: 'dark',
  login_message: ' Notes for teams ',
  privacy_url: 'https://acme.example/privacy',
  terms_url: 'http://acme.example/terms',
  show_powered_by: false,
  custom_css_urls: ['/branding/custom.css?v=0123456789abcdef', 'https://cdn.acme.example/x.css', '/evil.css'],
  texts: { 'sign_in.title': 'Welcome to {product}', 'sign_in.subtitle_app': 'for {app}', empty: ' ' },
}

afterEach(() => {
  document.getElementById('lullaby-brand-data')?.remove()
  resetBrandCache()
})

describe('the server brand', () => {
  it('is read as the page uses it, every address and colour checked', () => {
    const b = parseBrand(ACME)!
    expect(b.productName).toBe('Acme')
    expect(b.name).toBe('Acme Notes')
    expect(b.logoUrl).toBe(ASSET)
    expect(b.logoDarkUrl).toBe('https://cdn.acme.example/logo-dark.svg')
    expect(b.iconUrl).toBeNull()
    expect(b.colors.primary).toBe('#0b1f4d')
    expect(b.layout).toBe('split')
    expect(b.corners).toBe('pill')
    expect(b.fontStack).toContain('Charter')
    expect(b.buttonStyle).toBe('soft')
    expect(b.colorScheme).toBe('dark')
    expect(b.loginMessage).toBe('Notes for teams')
    expect(b.termsUrl).toBeNull()
    expect(b.showPoweredBy).toBe(false)
    expect(b.customCssUrls).toEqual(['/branding/custom.css?v=0123456789abcdef', 'https://cdn.acme.example/x.css'])
    expect(b.texts).toEqual({ 'sign_in.title': 'Welcome to {product}', 'sign_in.subtitle_app': 'for {app}' })
  })

  it('falls back to the default look for anything missing or unknown', () => {
    const b = parseBrand({ layout: 'diagonal', colors: { primary: 'navy' } })!
    expect(b.productName).toBe('Lullaby')
    expect(b.layout).toBe('centered')
    expect(b.colors.primary).toBe(DEFAULT_BRAND.colors.primary)
    expect(b.showPoweredBy).toBe(false)
    expect(parseBrand(null)).toBeNull()
  })

  it('comes from the page the server sent, for the same app only', () => {
    const el = document.createElement('script')
    el.type = 'application/json'
    el.id = 'lullaby-brand-data'
    el.textContent = JSON.stringify({ deployment: { product_name: 'Acme' }, app: ACME })
    document.head.appendChild(el)
    expect(readInjected().deployment?.productName).toBe('Acme')
    expect(knownBrand('')?.name).toBe('Acme')
    expect(knownBrand('notes')?.name).toBe('Acme Notes')
    expect(knownBrand('other')).toBeNull()
  })
})

describe('the words', () => {
  it('fill {product} and {app}, and keep the default when unchanged', () => {
    const b = parseBrand(ACME)!
    expect(brandText(b, 'sign_in.title', 'Sign in')).toBe('Welcome to Acme')
    expect(brandText(b, 'sign_in.subtitle_app', 'to continue to {app}')).toBe('for Acme Notes')
    expect(brandText(b, 'sign_up.title', 'Create your {product} account')).toBe('Create your Acme account')
  })
})

describe('the checks', () => {
  it('drop colours that are not hex and links that are not https or an uploaded file', () => {
    expect(safeColor('red')).toBeNull()
    expect(safeColor('#abc;background:url(x)')).toBeNull()
    expect(safeColor('#ABC')).toBe('#aabbcc')
    expect(safeHttpsUrl('http://acme.example/logo.png')).toBeNull()
    expect(safeHttpsUrl('javascript:alert(1)')).toBeNull()
    expect(safeImageUrl(ASSET)).toBe(ASSET)
    expect(safeImageUrl('/branding/assets/../../x.png')).toBeNull()
    expect(safeImageUrl('data:image/svg+xml,<svg/>')).toBeNull()
  })
})

describe('the colours', () => {
  it('put dark text on a light primary and white on a dark one', () => {
    expect(onColor('#fde047')).toBe('#1a1a22')
    expect(onColor('#1e293b')).toBe('#ffffff')
    expect(onColor('#5b5bd6')).toBe('#ffffff')
    expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 0)
  })
  it('lighten a dark primary for the dark theme, as the server does', () => {
    const dark = darkVariant('#0b1f4d')
    expect(dark).not.toBe('#0b1f4d')
    expect(contrast(dark, '#1c1c22')).toBeGreaterThanOrEqual(3)
    expect(darkVariant('#22c55e')).toBe('#22c55e')
  })
  it('warn about a pale primary', () => {
    const pale = parseBrand({ colors: { primary: '#f5f5f5' } })!
    expect(contrastWarnings(pale).some((w) => w.field === 'primary_color')).toBe(true)
    expect(contrastWarnings(parseBrand({ colors: { primary: '#0b1f4d' } })!)).toEqual([])
  })
  it('go on the frame as variables, never on <html>', () => {
    const vars = frameVars(parseBrand(ACME)!) as Record<string, string>
    expect(vars['--b-primary']).toBe('#0b1f4d')
    expect(vars['--brand-canvas']).toBe('#f8fafc')
    expect(vars['--font-sans']).toContain('Charter')
    expect(document.documentElement.style.getPropertyValue('--primary-fill')).toBe('')
  })
})
