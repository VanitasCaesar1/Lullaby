import { describe, expect, it } from 'vitest'
import {
  draftOf, draftProblems, groupedKeys, isDirty, layerBrand, previewApp, previewDeployment, saveBody, withServerColours,
  type AppBrandingView, type DeploymentBrandingView,
} from './brandEditor'
import { DEFAULT_BRAND, parseBrand } from './branding'

const ASSET = `/branding/assets/${'a'.repeat(64)}.svg`
const FONT = `/branding/assets/${'b'.repeat(64)}.woff2`

const view = (over: Partial<DeploymentBrandingView> = {}): DeploymentBrandingView => ({
  settings: {},
  texts: {},
  defaults: { product_name: 'Lullaby' },
  resolved: {},
  warnings: [],
  text_keys: [
    { key: 'sign_in.title', group: 'Sign in', label: 'Heading', default: 'Sign in', placeholders: ['{product}', '{app}'] },
    { key: 'email.footer', group: 'Emails', label: 'Footer', default: 'This email was sent by {product}', placeholders: ['{product}'] },
  ],
  fonts: [],
  updated_at: null,
  ...over,
})

describe('the preview of a draft', () => {
  it('layers the draft over config, leaving the colour maths to the server', () => {
    const d = draftOf({ product_name: 'Acme', primary_color: '#0B1F4D', layout: 'split', logo_url: ASSET })
    d.texts['sign_in.title'] = 'Welcome to {product}'
    const b = previewDeployment(view({ defaults: { product_name: 'Lullaby', privacy_url: 'https://acme.example/privacy' } }), d)
    expect(b.productName).toBe('Acme')
    expect(b.name).toBe('Acme')
    expect(b.colors.primary).toBe('#0b1f4d')
    // No dark twin or label is made here: the preview takes them from the server's answer.
    expect(b.colors.primaryDark).toBe(DEFAULT_BRAND.colors.primaryDark)
    expect(b.layout).toBe('split')
    expect(b.logoUrl).toBe(ASSET)
    expect(b.privacyUrl).toBe('https://acme.example/privacy')
    expect(b.texts['sign_in.title']).toBe('Welcome to {product}')
  })

  it('keeps what an unfinished field would break: a half-typed colour or address is not shown', () => {
    const b = previewDeployment(view(), draftOf({ primary_color: '#0b1f', logo_url: 'https://' }))
    expect(b.colors.primary).toBe(DEFAULT_BRAND.colors.primary)
    expect(b.logoUrl).toBeNull()
  })

  it('shows an app over what it inherits, naming the app', () => {
    const app: AppBrandingView = {
      client_id: 'notes', app_name: 'Notes', settings: {}, resolved: {}, warnings: [], updated_at: null,
      inherited: { product_name: 'Acme', display_name: 'Notes', app_name: 'Notes', client_id: 'notes', colors: { primary: '#0b1f4d' }, layout: 'split' },
    }
    const b = previewApp(app, draftOf({ product_name: 'Acme Notes', primary_color: '#0f766e' }))
    expect(b.productName).toBe('Acme')
    expect(b.name).toBe('Acme Notes')
    expect(b.colors.primary).toBe('#0f766e')
    expect(b.layout).toBe('split')
  })

  it('takes the new inputs and the server\'s colours for the draft', () => {
    const local = previewDeployment(view(), draftOf({ density: 'comfortable', elevation: 'flush', motion: 'off', layout: 'split' }))
    expect([local.density, local.elevation, local.motion]).toEqual(['comfortable', 'flush', 'off'])
    const steps = (nine: string) => Array.from({ length: 12 }, (_, i) => (i === 8 ? nine : '#aaaaaa'))
    const alpha = Array.from({ length: 12 }, () => '#aaaaaa80')
    const scheme = (nine: string, on: string) => ({ accent: { solid: steps(nine), alpha }, gray: { solid: steps('#777777'), alpha }, on_solid: on })
    const server = parseBrand({
      layout: 'centered',
      colors: { primary: '#f6e27a', on_primary: '#1a1a22', primary_dark: '#f6e27a', on_primary_dark: '#1a1a22' },
      scales: { light: scheme('#f6e27a', '#1a1a22'), dark: scheme('#f6e27a', '#1a1a22') },
    })
    const b = withServerColours(local, server)
    expect(b.layout).toBe('split')
    expect(b.colors.onPrimary).toBe('#1a1a22')
    expect(b.scales?.light.accent.solid[8]).toBe('#f6e27a')
    expect(withServerColours(local, null)).toBe(local)
  })

  it('checks the grey tint as a colour', () => {
    expect(draftProblems(draftOf({ gray_tint: 'grey' })).gray_tint).toBe('A colour as #rrggbb')
    expect(draftProblems(draftOf({ gray_tint: '#aa5500' })).gray_tint).toBeUndefined()
  })

  it('uses an uploaded font only when there is one', () => {
    expect(layerBrand(DEFAULT_BRAND, { font: 'custom' }).font).toBe('default')
    const b = layerBrand(DEFAULT_BRAND, { font: 'custom', custom_font_url: FONT })
    expect(b.font).toBe('custom')
    expect(b.customFontUrl).toBe(FONT)
    const serif = layerBrand(DEFAULT_BRAND, { font: 'serif' })
    expect(serif.fontStack).toContain('Charter')
    expect(serif.fontDisplayStack).toBe(serif.fontStack)
    // Back to the default font: Instrument Sans for text and Fraunces for titles.
    const back = layerBrand(serif, { font: 'default' })
    expect(back.fontStack).toContain('Instrument Sans')
    expect(back.fontDisplayStack).toContain('Fraunces Lullaby')
  })
})

describe('what is saved', () => {
  it('leaves empty fields out so they inherit, keeps switches, and keeps other languages', () => {
    const d = draftOf({ product_name: ' Acme ', login_message: '', show_powered_by: false, custom_css: '.a{}\n' }, { en: { 'sign_in.title': 'Hi' }, pt: { 'sign_in.title': 'Olá' } })
    d.texts['email.footer'] = '  '
    expect(saveBody(d, { pt: { 'sign_in.title': 'Olá' } })).toEqual({
      settings: { product_name: 'Acme', show_powered_by: false, custom_css: '.a{}\n' },
      texts: { pt: { 'sign_in.title': 'Olá' }, en: { 'sign_in.title': 'Hi' } },
    })
  })

  it('knows when the draft differs from what is published', () => {
    const saved = { product_name: 'Acme' }
    const d = draftOf(saved)
    expect(isDirty(d, saved)).toBe(false)
    d.settings.product_name = 'Acme '
    expect(isDirty(d, saved)).toBe(false)
    d.settings.layout = 'split'
    expect(isDirty(d, saved)).toBe(true)
  })
})

describe('the checks before a proof is asked for', () => {
  it('name each field the server would refuse', () => {
    const p = draftProblems(draftOf({
      product_name: 'Acme: ID', primary_color: 'navy', logo_url: 'http://acme.example/l.png', privacy_url: 'acme.example',
      font: 'custom', login_message: '<b>hi</b>', custom_css: '@import url(x.css);',
    }))
    expect(Object.keys(p).sort()).toEqual(['custom_css', 'custom_font_url', 'login_message', 'logo_url', 'primary_color', 'privacy_url', 'product_name'])
    expect(draftProblems(draftOf({ product_name: 'Acme', primary_color: '#0b1f4d', logo_url: ASSET }))).toEqual({})
  })
})

describe('the text keys', () => {
  it('are grouped in the server order', () => {
    expect(groupedKeys(view().text_keys).map(([g]) => g)).toEqual(['Sign in', 'Emails'])
  })
})

describe('words per language', () => {
  it('edits and saves one language, keeping the others', () => {
    const saved = { en: { 'sign_in.title': 'Hi' }, hi: { 'sign_in.title': 'नमस्ते' } }
    const d = draftOf({}, saved, 'hi')
    expect(d.texts).toEqual({ 'sign_in.title': 'नमस्ते' })
    d.texts['sign_in.submit'] = ' आगे '
    expect(isDirty(d, {}, saved, 'hi')).toBe(true)
    expect(saveBody(d, saved, 'hi').texts).toEqual({
      en: { 'sign_in.title': 'Hi' },
      hi: { 'sign_in.title': 'नमस्ते', 'sign_in.submit': 'आगे' },
    })
    const cleared = draftOf({}, saved, 'hi')
    cleared.texts = {}
    expect(saveBody(cleared, saved, 'hi').texts).toEqual({ en: { 'sign_in.title': 'Hi' } })
  })
})
