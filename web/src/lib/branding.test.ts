// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import {
  brandText, contrast, DEFAULT_BRAND, frameVars, knownBrand, onColor, parseBrand, parseScales,
  readInjected, resetBrandCache, safeColor, safeHttpsUrl, safeImageUrl,
} from './branding'

/** A scheme as the server sends it: twelve solid and alpha steps per hue. */
const scheme = (accent9: string, onSolid: string) => ({
  accent: {
    solid: Array.from({ length: 12 }, (_, i) => (i === 8 ? accent9 : `#0000${(i + 16).toString(16)}`)),
    alpha: Array.from({ length: 12 }, (_, i) => `#000000${(i + 16).toString(16)}`),
  },
  gray: {
    solid: Array.from({ length: 12 }, (_, i) => `#1111${(i + 16).toString(16)}`),
    alpha: Array.from({ length: 12 }, (_, i) => `#111111${(i + 16).toString(16)}`),
  },
  on_solid: onSolid,
})
const SCALES = { light: scheme('#0b1f4d', '#ffffff'), dark: { ...scheme('#7d8fbd', '#1a1a22'), adjusted_from: '#5A6C9A' } }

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
    expect(b.fontDisplayStack).toBe(b.fontStack) // a brand's own font sets titles too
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
  it('take the server\'s scales only when every step is a colour', () => {
    const scales = parseScales(SCALES)!
    expect(scales.light.accent.solid[8]).toBe('#0b1f4d')
    expect(scales.dark.onSolid).toBe('#1a1a22')
    expect(scales.dark.adjustedFrom).toBe('#5a6c9a')
    expect(scales.light.adjustedFrom).toBeNull()
    expect(parseScales({ ...SCALES, light: { ...SCALES.light, accent: { ...SCALES.light.accent, solid: ['#fff'] } } })).toBeNull()
    const bad = SCALES.light.gray.solid.map((v, i) => (i === 3 ? 'red; x: y' : v))
    expect(parseScales({ ...SCALES, light: { ...SCALES.light, gray: { ...SCALES.light.gray, solid: bad } } })).toBeNull()
    expect(parseScales(null)).toBeNull()
  })
  it('read the new inputs, with their defaults for anything else', () => {
    const b = parseBrand({ ...ACME, density: 'compact', elevation: 'flush', motion: 'off', contract_version: 2, scales: SCALES })!
    expect([b.density, b.elevation, b.motion, b.contractVersion]).toEqual(['compact', 'flush', 'off', 2])
    expect(b.scales?.light.accent.solid[8]).toBe('#0b1f4d')
    const odd = parseBrand({ ...ACME, density: 'huge', elevation: 1, motion: 'fast', contract_version: 9 })!
    expect([odd.density, odd.elevation, odd.motion, odd.contractVersion, odd.scales]).toEqual(['default', 'raised', 'on', 1, null])
  })
  it('go on the frame as the server\'s variables, never on <html>', () => {
    const vars = frameVars(parseBrand({ ...ACME, scales: SCALES })!) as Record<string, string>
    expect(vars['--b-accent-9']).toBe('#0b1f4d')
    expect(vars['--b-accent-dark-9']).toBe('#7d8fbd')
    expect(vars['--b-gray-1']).toBe('#111110')
    expect(vars['--b-accent-a1']).toBe('#00000010')
    expect(vars['--b-gray-dark-a12']).toBe('#1111111b')
    expect(vars['--b-on-solid']).toBe('#ffffff')
    expect(vars['--b-on-solid-dark']).toBe('#1a1a22')
    expect(vars['--brand-canvas']).toBe('#f8fafc')
    expect(vars['--font-sans']).toContain('Charter')
    expect(vars['--lx-font-sans']).toBe(vars['--font-sans'])
    expect(vars['--lx-font-display']).toBe(vars['--font-sans'])
    expect(document.documentElement.style.getPropertyValue('--primary-fill')).toBe('')
  })
  it('set no scale variables before the server\'s brand is known, so the frame wears Lullaby\'s own', () => {
    const vars = frameVars(DEFAULT_BRAND) as Record<string, string>
    expect(Object.keys(vars).filter((k) => k.startsWith('--b-accent') || k.startsWith('--b-on'))).toEqual([])
  })
  it('write the faces for the default brand too: Instrument Sans for text, Fraunces for titles', () => {
    // The console's chunk sets its own display face on :root once it has loaded; the frame must always say its own.
    const vars = frameVars(DEFAULT_BRAND) as Record<string, string>
    expect(vars['--lx-font-sans']).toMatch(/^'Instrument Sans Variable', 'Instrument Sans', /)
    expect(vars['--lx-font-display']).toMatch(/^'Fraunces Lullaby', 'Iowan Old Style', /)
    expect(vars['--font-sans']).toBe(vars['--lx-font-sans'])
    expect(JSON.stringify(vars)).not.toContain('Manrope')
  })
})
