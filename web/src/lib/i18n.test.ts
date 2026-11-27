import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { CATALOGUES, LOCALES, fromUiLocales, pickLocale, resetLocale, setLocale, supportedLocale, tr } from './i18n'
import { brandText, DEFAULT_BRAND } from './branding'

/** The hosted pages whose words go through the catalogues. */
const FILES = [
  'src/pages/UniversalLogin.tsx',
  'src/pages/auth/signin-parts.tsx',
  'src/pages/ConsentPage.tsx',
  'src/pages/DevicePage.tsx',
  'src/components/auth/SignInFrame.tsx',
  'src/lib/sign-in-options.ts',
]

/** Every `t('key', "English")`, `tr(...)` and `brandText(x, 'key', 'English')` in the hosted pages. */
function usedKeys(): Map<string, string> {
  const pat = /(?:\b(?:t|tr)\(|brandText\(\s*\w+\s*,\s*)'([a-z_]+\.[a-z0-9_.]+)'\s*,\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')/g
  const out = new Map<string, string>()
  for (const f of FILES) {
    const src = readFileSync(resolve(__dirname, '..', '..', f), 'utf8')
    for (const m of src.matchAll(pat)) {
      const raw = m[2]
      const english = raw.startsWith('"') ? JSON.parse(raw) as string : raw.slice(1, -1).replace(/\\'/g, "'")
      out.set(m[1], english)
    }
  }
  return out
}

const placeholders = (s: string) => [...s.matchAll(/\{[a-z]+\}/g)].map((m) => m[0]).sort()

afterEach(() => {
  resetLocale()
  try { localStorage.removeItem('lullaby.locale') } catch { /* node */ }
})

describe('catalogues', () => {
  it('every key the hosted pages use is in every catalogue, with the same English', () => {
    const used = usedKeys()
    expect(used.size).toBeGreaterThan(150)
    for (const [key, english] of used) {
      expect(CATALOGUES.en[key], `en: ${key}`).toBe(english)
      for (const l of LOCALES) expect(CATALOGUES[l][key], `${l}: ${key}`).toBeTypeOf('string')
    }
  })

  it('every catalogue has the same keys and the same placeholders', () => {
    const keys = Object.keys(CATALOGUES.en).sort()
    for (const l of LOCALES) {
      expect(Object.keys(CATALOGUES[l]).sort(), l).toEqual(keys)
      for (const k of keys) {
        expect(placeholders(CATALOGUES[l][k]), `${l}: ${k}`).toEqual(placeholders(CATALOGUES.en[k]))
        if (CATALOGUES.en[k]) expect(CATALOGUES[l][k].trim(), `${l}: ${k} is empty`).not.toBe('')
      }
    }
  })
})

describe('negotiation', () => {
  it('takes ui_locales, then the person\'s choice, then the server\'s, then English', () => {
    expect(pickLocale({ uiLocales: 'fr es-MX', stored: 'hi', server: 'en' })).toBe('es')
    expect(pickLocale({ uiLocales: 'fr', stored: 'hi', server: 'es' })).toBe('hi')
    expect(pickLocale({ uiLocales: null, stored: null, server: 'es' })).toBe('es')
    expect(pickLocale({ uiLocales: 'de', stored: 'xx', server: 'fr' })).toBe('en')
    expect(fromUiLocales('  hi-IN  en')).toBe('hi')
    expect(supportedLocale('ES_419')).toBe('es')
    expect(supportedLocale('eng')).toBeNull()
  })

  it('brandText prefers the operator\'s words in the language, then the catalogue, then English', () => {
    resetLocale()
    setLocale('hi')
    expect(tr('ul.continue', 'Continue')).toBe('जारी रखें')
    expect(brandText(DEFAULT_BRAND, 'sign_in.title', 'Sign in')).toBe('साइन इन करें')
    const custom = { ...DEFAULT_BRAND, locale: 'hi', texts: { 'sign_in.title': 'स्वागत है' } }
    expect(brandText(custom, 'sign_in.title', 'Sign in')).toBe('स्वागत है')
    // English overrides never show on a Hindi page.
    const english = { ...DEFAULT_BRAND, locale: 'en', texts: { 'sign_in.title': 'Welcome to Acme' } }
    expect(brandText(english, 'sign_in.title', 'Sign in')).toBe('साइन इन करें')
    setLocale('en')
    expect(brandText(english, 'sign_in.title', 'Sign in')).toBe('Welcome to Acme')
    expect(tr('device.sign_in_to_app', 'Sign in to {app}', { app: 'Notes' })).toBe('Sign in to Notes')
  })
})
