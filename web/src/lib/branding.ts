import { useEffect, useState } from 'react'

/**
 * An app's look on the hosted pages, from the public GET /clients/:id/branding. Every field an operator typed is
 * checked before the page uses it: colours must be hex, links must be https. Anything else is ignored, and the
 * page keeps Lullaby's default look.
 */
export interface ClientBranding {
  name: string
  logoUrl: string | null
  primaryColor: string | null
  backgroundColor: string | null
  accentColor: string | null
  customCssUrl: string | null
  faviconUrl: string | null
  loginMessage: string | null
  privacyPolicyUrl: string | null
  termsUrl: string | null
}

const HEX = /^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i

/** A `#rgb` or `#rrggbb` colour, lower-cased and expanded to six digits; null for anything else. */
export function safeColor(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const v = value.trim()
  if (!HEX.test(v)) return null
  const hex = v.slice(1).toLowerCase()
  return `#${hex.length === 3 ? hex.replace(/./g, (c) => c + c) : hex}`
}

/** An absolute https URL; null for anything else (relative, http, javascript:, data:). */
export function safeHttpsUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null
  try {
    const url = new URL(value.trim())
    return url.protocol === 'https:' ? url.toString() : null
  } catch {
    return null
  }
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null
}

/** The branding answer as the page uses it. `name` falls back to `client_name` (an older answer's field). */
export function parseBranding(body: unknown): ClientBranding | null {
  if (!body || typeof body !== 'object') return null
  const b = body as Record<string, unknown>
  return {
    name: text(b.name) ?? text(b.client_name) ?? '',
    logoUrl: safeHttpsUrl(b.logo_url),
    primaryColor: safeColor(b.primary_color),
    backgroundColor: safeColor(b.background_color),
    accentColor: safeColor(b.accent_color),
    customCssUrl: safeHttpsUrl(b.custom_css_url),
    faviconUrl: safeHttpsUrl(b.favicon_url),
    loginMessage: text(b.login_message),
    privacyPolicyUrl: safeHttpsUrl(b.privacy_policy_url),
    termsUrl: safeHttpsUrl(b.terms_url),
  }
}

/** Relative luminance (WCAG 2) of a `#rrggbb` colour. */
function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
}

/** The label colour on a fill: white unless dark text has more contrast (a light brand colour). */
export function onColor(hex: string): '#ffffff' | '#1a1a22' {
  const l = luminance(hex)
  const onWhite = 1.05 / (l + 0.05)
  const onDark = (l + 0.05) / (0.0108 + 0.05) // #1a1a22
  return onWhite >= onDark ? '#ffffff' : '#1a1a22'
}

/** The CSS variables an app's branding sets on <html> (see src/styles/tokens.css). */
export function brandVariables(b: ClientBranding | null): Record<string, string> {
  if (!b) return {}
  const vars: Record<string, string> = {}
  if (b.primaryColor) {
    vars['--primary-fill'] = b.primaryColor
    vars['--on-primary'] = onColor(b.primaryColor)
  }
  if (b.backgroundColor) vars['--brand-canvas'] = b.backgroundColor
  if (b.accentColor) vars['--brand-accent'] = b.accentColor
  return vars
}

const cache = new Map<string, Promise<ClientBranding | null>>()

/** One read per app per page load. A failed read is not kept, so the next caller tries again. */
export function loadBranding(clientId: string): Promise<ClientBranding | null> {
  const hit = cache.get(clientId)
  if (hit) return hit
  const read = fetch(`/clients/${encodeURIComponent(clientId)}/branding`)
    .then((res) => (res.ok ? res.json() : null))
    .then(parseBranding)
    .catch(() => null)
    .then((b) => {
      if (!b) cache.delete(clientId)
      return b
    })
  cache.set(clientId, read)
  return read
}

/** The app's branding, or null while it loads, when there is no app, or when it cannot be read. */
export function useClientBranding(clientId: string): ClientBranding | null {
  const [branding, setBranding] = useState<ClientBranding | null>(null)
  useEffect(() => {
    setBranding(null)
    if (!clientId) return
    let live = true
    void loadBranding(clientId).then((b) => live && setBranding(b))
    return () => {
      live = false
    }
  }, [clientId])
  return branding
}

/**
 * Put the app's look on the page while it is shown: its colours on <html>, its stylesheet and its icon. Everything
 * is taken off again when the page goes, so the account pages and the console keep the default look.
 */
export function useApplyBranding(b: ClientBranding | null) {
  useEffect(() => {
    if (!b) return
    const root = document.documentElement
    const vars = brandVariables(b)
    for (const [k, v] of Object.entries(vars)) root.style.setProperty(k, v)

    let sheet: HTMLLinkElement | null = null
    if (b.customCssUrl) {
      sheet = document.createElement('link')
      sheet.rel = 'stylesheet'
      sheet.href = b.customCssUrl
      sheet.referrerPolicy = 'no-referrer'
      document.head.appendChild(sheet)
    }

    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    const defaultIcon = icon?.getAttribute('href') ?? null
    const defaultType = icon?.getAttribute('type') ?? null
    if (icon && b.faviconUrl) {
      icon.removeAttribute('type')
      icon.href = b.faviconUrl
    }

    return () => {
      for (const k of Object.keys(vars)) root.style.removeProperty(k)
      sheet?.remove()
      if (icon && b.faviconUrl && defaultIcon) {
        icon.setAttribute('href', defaultIcon)
        if (defaultType) icon.setAttribute('type', defaultType)
      }
    }
  }, [b])
}
