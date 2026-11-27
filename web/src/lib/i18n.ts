/**
 * The language of the hosted pages (sign-in, sign-up, codes, consent, device): English, Hindi, Spanish. The account
 * pages and the console stay English for now. Docs: docs/src/advanced/languages.md.
 *
 * Which language: the `ui_locales` parameter (OpenID Connect; `/authorize` forwards it), then the one the person picked
 * here (kept in this browser), then the one the server chose for the page (from `Accept-Language`, else the
 * deployment's `default_locale`), then English. Requests the hosted pages make send it as `Accept-Language`, so the
 * codes and links mailed to the person are in it too.
 *
 * Words: every string goes through `brandText(brand, key, english)` (lib/branding.ts): the operator's text for the key
 * in this language, else this language's catalogue (`src/i18n/<lang>.ts`), else the English given inline. `en.ts`
 * holds those same English strings; a test checks every key used is in every catalogue.
 */
import { useSyncExternalStore } from 'react'
import { en } from '@/i18n/en'
import { hi } from '@/i18n/hi'
import { es } from '@/i18n/es'

export const LOCALES = ['en', 'hi', 'es'] as const
export type Locale = (typeof LOCALES)[number]

/** Each language's own name, for the picker. */
export const LOCALE_NAMES: Record<Locale, string> = { en: 'English', hi: 'हिन्दी', es: 'Español' }

export const CATALOGUES: Record<Locale, Record<string, string>> = { en, hi, es }

const STORAGE_KEY = 'lullaby.locale'

/** The supported language a tag names (`es-MX` is `es`), or null. */
export function supportedLocale(tag: string | null | undefined): Locale | null {
  const primary = (tag ?? '').trim().split(/[-_]/)[0]?.toLowerCase() ?? ''
  return (LOCALES as readonly string[]).includes(primary) ? (primary as Locale) : null
}

/** The first supported of space-separated `ui_locales`, or null. */
export function fromUiLocales(value: string | null | undefined): Locale | null {
  for (const tag of (value ?? '').split(/\s+/)) {
    const l = supportedLocale(tag)
    if (l) return l
  }
  return null
}

/** The language of a page from what is known, in order (see the module comment). */
export function pickLocale(input: { uiLocales?: string | null; stored?: string | null; server?: string | null }): Locale {
  return fromUiLocales(input.uiLocales) ?? supportedLocale(input.stored) ?? supportedLocale(input.server) ?? 'en'
}

function readStored(): string | null {
  try {
    return typeof localStorage !== 'undefined' ? localStorage.getItem(STORAGE_KEY) : null
  } catch {
    return null
  }
}

function readServer(): string | null {
  try {
    const el = typeof document !== 'undefined' ? document.getElementById('lullaby-brand-data') : null
    if (!el?.textContent) return null
    const data = JSON.parse(el.textContent) as { app?: { locale?: unknown }; deployment?: { locale?: unknown } }
    const l = data.app?.locale ?? data.deployment?.locale
    return typeof l === 'string' ? l : null
  } catch {
    return null
  }
}

function initial(): Locale {
  if (typeof window === 'undefined') return 'en'
  return pickLocale({
    uiLocales: new URLSearchParams(window.location.search).get('ui_locales'),
    stored: readStored(),
    server: readServer(),
  })
}

let current: Locale | null = null
const listeners = new Set<() => void>()

/** The language the hosted pages are in now. */
export function getLocale(): Locale {
  if (current === null) {
    current = initial()
    if (typeof document !== 'undefined') document.documentElement.lang = current
  }
  return current
}

/** Switch language (the picker): kept in this browser, and every page part re-renders. */
export function setLocale(locale: Locale) {
  current = locale
  try {
    localStorage.setItem(STORAGE_KEY, locale)
  } catch {
    // Private mode: the choice lasts for this page only.
  }
  if (typeof document !== 'undefined') document.documentElement.lang = locale
  listeners.forEach((l) => l())
}

/** The current language; the component re-renders when it changes. */
export function useLocale(): Locale {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    getLocale,
    () => 'en' as Locale,
  )
}

/** The catalogue's text for `key` in the current language, or undefined (English is given inline). */
export function translate(key: string): string | undefined {
  const l = getLocale()
  return l === 'en' ? undefined : CATALOGUES[l][key]
}

/** `key` in the current language, else `english`; `{name}` placeholders filled from `vars`. */
export function tr(key: string, english: string, vars?: Record<string, string | number>): string {
  let s = translate(key) ?? english
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, String(v))
  return s
}

/** Forget the language (tests). */
export function resetLocale() {
  current = null
}
