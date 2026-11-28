import { readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { isValidElement } from 'react'
import { CATALOGUES, LOCALES, fromUiLocales, pickLocale, resetLocale, setLocale, supportedLocale, tr, trNodes } from './i18n'
import { brandText, DEFAULT_BRAND } from './branding'

/**
 * The hosted pages whose words go through the catalogues (docs/designs/design-system.md, section 8): every page drawn
 * in the sign-in frame, and the modules that give them words. `check:design` (rule `copy`) fails on words in these
 * pages that skip the catalogues.
 */
const FILES = [
  'src/App.tsx',
  'src/components/auth/SignInFrame.tsx',
  'src/components/CaptchaWidget.tsx',
  'src/components/StatusCard.tsx',
  'src/pages/UniversalLogin.tsx',
  'src/pages/ConsentPage.tsx',
  'src/pages/DevicePage.tsx',
  'src/pages/SignedOut.tsx',
  'src/pages/AppHandoff.tsx',
  'src/pages/MagicLink.tsx',
  'src/pages/Invite.tsx',
  'src/pages/OrgSetup.tsx',
  'src/pages/account/EmailChangeConfirm.tsx',
  ...readdirSync(resolve(__dirname, '..', 'pages', 'auth'))
    .filter((f) => f.endsWith('.tsx') && !f.includes('.test.'))
    .map((f) => `src/pages/auth/${f}`),
  // The step components (`readdirSync` does not descend into subdirectories, so the steps are listed on their own) and
  // the flow definitions, whose calls give the words a refusal or a lost state shows.
  ...readdirSync(resolve(__dirname, '..', 'pages', 'auth', 'steps'))
    .filter((f) => f.endsWith('.tsx') && !f.includes('.test.'))
    .map((f) => `src/pages/auth/steps/${f}`),
  ...readdirSync(resolve(__dirname, '..', 'flows'))
    .filter((f) => f.endsWith('.ts') && !f.includes('.test.'))
    .map((f) => `src/flows/${f}`),
  'src/lib/sign-in-options.ts',
  'src/lib/api-helpers.ts',
  'src/lib/captcha-gate.ts',
  'src/lib/returnTo.ts',
  'src/lib/ssoErrors.ts',
  'src/lib/setupLink.ts',
  'src/lib/samlSp.ts',
]

/** Every `t('key', "English")`, `tr(...)`, `trNodes(...)` and `brandText(x, 'key', 'English')` in the hosted pages. */
function usedKeys(): Map<string, string> {
  const pat = /(?:\b(?:t|tr|trNodes)\(|brandText\(\s*\w+\s*,\s*)'([a-z_]+\.[a-z0-9_.]+)'\s*,\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')/g
  const out = new Map<string, string>()
  for (const f of FILES) {
    const src = readFileSync(resolve(__dirname, '..', '..', f), 'utf8')
    for (const m of src.matchAll(pat)) {
      const raw = m[2]
      const english = raw.startsWith('"') ? JSON.parse(raw) as string : raw.slice(1, -1).replace(/\\'/g, "'")
      // One wording per message: a key means the same English everywhere it is used.
      const before = out.get(m[1])
      if (before !== undefined && before !== english) throw new Error(`${m[1]} has two wordings: "${before}" and "${english}" (${f})`)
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
    expect(used.size).toBeGreaterThan(400)
    for (const [key, english] of used) {
      expect(CATALOGUES.en[key], `en: ${key}`).toBe(english)
      for (const l of LOCALES) expect(CATALOGUES[l][key], `${l}: ${key}`).toBeTypeOf('string')
    }
  })

  it('the catalogues hold only the keys the hosted pages use', () => {
    const used = usedKeys()
    // `error.<code>` keys are looked up by the server's code (lib/errors.ts), not by a `tr()` call.
    expect(Object.keys(CATALOGUES.en).filter((k) => !k.startsWith('error.') && !used.has(k))).toEqual([])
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

describe('error codes', () => {
  /** `contracts/errors.json`, written from `ErrorCode::ALL` by the docs test (docs/designs/flows-and-contracts.md, §3.2 and §4). */
  const codes: { code: string; status: number; audience: string }[] = JSON.parse(
    readFileSync(resolve(__dirname, '..', '..', '..', 'contracts', 'errors.json'), 'utf8'),
  )

  it('every code the hosted pages or the account pages show has text in every catalogue', () => {
    expect(codes.length).toBeGreaterThan(0)
    const shown = codes.filter((c) => c.audience === 'hosted' || c.audience === 'account')
    expect(shown.length).toBeGreaterThan(0)
    const missing: string[] = []
    for (const { code } of shown) {
      for (const l of LOCALES) {
        const text = CATALOGUES[l][`error.${code}`]
        if (typeof text !== 'string' || text.trim() === '') missing.push(`${l}: error.${code}`)
      }
    }
    expect(missing).toEqual([])
  })
})

describe('negotiation', () => {
  it('takes ui_locales, then the person\'s choice, then the server\'s, then English', () => {
    expect(pickLocale({ uiLocales: 'fr hi-IN', stored: 'en', server: 'en' })).toBe('hi')
    expect(pickLocale({ uiLocales: 'fr', stored: 'hi', server: 'en' })).toBe('hi')
    expect(pickLocale({ uiLocales: null, stored: null, server: 'hi' })).toBe('hi')
    expect(pickLocale({ uiLocales: 'de', stored: 'xx', server: 'fr' })).toBe('en')
    expect(fromUiLocales('  hi-IN  en')).toBe('hi')
    expect(supportedLocale('HI_IN')).toBe('hi')
    // Spanish is not offered: it falls back to English.
    expect(supportedLocale('es-MX')).toBeNull()
    expect(pickLocale({ uiLocales: 'es', stored: 'es', server: 'es' })).toBe('en')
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

  it('trNodes puts the nodes where each language\'s sentence has its placeholders', () => {
    const text = (nodes: unknown[]) => nodes.map((n) => {
      const child = isValidElement(n) ? (n.props as { children: unknown }).children : n
      return typeof child === 'string' ? child : '<b>'
    }).join('')
    resetLocale()
    setLocale('en')
    expect(text(trNodes('sso.continue_as', 'Continue as {email} from {org}.', { email: 'B', org: 'Acme' }))).toBe('Continue as B from Acme.')
    setLocale('hi')
    expect(text(trNodes('sso.continue_as', 'Continue as {email} from {org}.', { email: 'B', org: 'Acme' }))).toBe('Acme से B के रूप में जारी रखें।')
  })
})
