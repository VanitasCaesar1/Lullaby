import { useEffect, useState, useSyncExternalStore, type CSSProperties } from 'react'
import { getLocale, translate, useLocale } from '@/lib/i18n'

/**
 * The brand on the hosted pages: the deployment's (product name, logo, colours, layout, words) and, while an app is
 * signing someone in, the app's over it. The server resolves the layers (`GET /branding?client_id=`, see
 * `crates/common/src/branding.rs`) and injects the result into `index.html` (`#lullaby-brand-data`), so the first
 * render already has it and nothing flashes; a later page for another app reads `/branding`. Every field is checked
 * again here before the page uses it: colours must be hex, images https or an uploaded asset, links https.
 */

export type Layout = 'centered' | 'split' | 'full_bleed'
export type Corners = 'square' | 'subtle' | 'rounded' | 'pill'
export type FontId = 'default' | 'system' | 'humanist' | 'geometric' | 'serif' | 'rounded' | 'mono' | 'custom'
export type ButtonStyle = 'solid' | 'soft' | 'outline'
export type ColorScheme = 'auto' | 'light' | 'dark'

export interface BrandColors {
  primary: string
  onPrimary: string
  primaryDark: string
  onPrimaryDark: string
  background: string | null
  backgroundDark: string | null
  accent: string | null
}

export interface Brand {
  /** What the deployment calls itself. */
  productName: string
  /** What the page shows: the app's branded name, else the product name. */
  name: string
  clientId: string | null
  /** The app's name when the page is for an app. */
  appName: string | null
  /** The organization whose brand is on top, on an organization-scoped sign-in. */
  organizationId: string | null
  organizationSlug: string | null
  organizationName: string | null
  logoUrl: string | null
  logoDarkUrl: string | null
  iconUrl: string | null
  backgroundImageUrl: string | null
  colors: BrandColors
  layout: Layout
  corners: Corners
  font: FontId
  fontStack: string
  customFontUrl: string | null
  buttonStyle: ButtonStyle
  colorScheme: ColorScheme
  loginMessage: string | null
  privacyUrl: string | null
  termsUrl: string | null
  supportUrl: string | null
  showPoweredBy: boolean
  customCssUrls: string[]
  texts: Record<string, string>
  /** The language `texts` are for. */
  locale: string
}

export const DEFAULT_PRODUCT_NAME = 'Lullaby'
export const DEFAULT_PRIMARY = '#2b3fd0'
export const DEFAULT_PRIMARY_DARK = '#8fa2ff'

export const FONT_STACKS: Record<FontId, string> = {
  default: "'Manrope Variable', ui-sans-serif, system-ui, sans-serif",
  system: "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif",
  humanist: "Seravek, 'Gill Sans Nova', Ubuntu, Calibri, 'DejaVu Sans', source-sans-pro, sans-serif",
  geometric: "Avenir, Montserrat, Corbel, 'URW Gothic', source-sans-pro, sans-serif",
  serif: "Charter, 'Bitstream Charter', 'Sitka Text', Cambria, Georgia, serif",
  rounded: "ui-rounded, 'Hiragino Maru Gothic ProN', Quicksand, Comfortaa, Manjari, 'Arial Rounded MT', 'Arial Rounded MT Bold', Calibri, source-sans-pro, sans-serif",
  mono: "ui-monospace, 'Cascadia Code', 'Source Code Pro', Menlo, Consolas, 'DejaVu Sans Mono', monospace",
  custom: "'Brand Font', 'Manrope Variable', ui-sans-serif, system-ui, sans-serif",
}

export const DEFAULT_BRAND: Brand = {
  productName: DEFAULT_PRODUCT_NAME,
  name: DEFAULT_PRODUCT_NAME,
  clientId: null,
  appName: null,
  organizationId: null,
  organizationSlug: null,
  organizationName: null,
  logoUrl: null,
  logoDarkUrl: null,
  iconUrl: null,
  backgroundImageUrl: null,
  colors: {
    primary: DEFAULT_PRIMARY,
    onPrimary: '#ffffff',
    primaryDark: DEFAULT_PRIMARY_DARK,
    onPrimaryDark: '#1a1a22',
    background: null,
    backgroundDark: null,
    accent: null,
  },
  layout: 'centered',
  corners: 'rounded',
  font: 'default',
  fontStack: FONT_STACKS.default,
  customFontUrl: null,
  buttonStyle: 'solid',
  colorScheme: 'auto',
  loginMessage: null,
  privacyUrl: null,
  termsUrl: null,
  supportUrl: null,
  showPoweredBy: false,
  customCssUrls: [],
  texts: {},
  locale: 'en',
}

// ── Checks ──────────────────────────────────────────────────────────

const HEX = /^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i
const ASSET = /^\/branding\/assets\/[0-9a-f]{64}\.(?:png|jpg|gif|webp|ico|svg|woff2|woff)$/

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

/** Whether `value` is an uploaded brand file's address. */
export function isAssetPath(value: unknown): value is string {
  return typeof value === 'string' && ASSET.test(value)
}

/** An image address the page may load: an uploaded asset or an https URL. */
export function safeImageUrl(value: unknown): string | null {
  return isAssetPath(value) ? value : safeHttpsUrl(value)
}

/** A stylesheet address: Lullaby's own `/branding/...css` or an https URL. */
function safeStylesheet(value: unknown): string | null {
  if (typeof value === 'string' && /^\/branding\/(?:apps\/[^/?#]+\/)?custom\.css\?v=[0-9a-f]{16}$/.test(value)) return value
  return safeHttpsUrl(value)
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value) ? (value as T) : fallback
}

// ── Colour ──────────────────────────────────────────────────────────

/** Relative luminance (WCAG 2) of a `#rrggbb` colour. */
export function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
}

/** The WCAG 2 contrast ratio of two `#rrggbb` colours. */
export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

/** The label colour on a fill: white unless dark text has more contrast (a light brand colour). */
export function onColor(hex: string): '#ffffff' | '#1a1a22' {
  return contrast(hex, '#ffffff') >= contrast(hex, '#1a1a22') ? '#ffffff' : '#1a1a22'
}

function mix(a: string, b: string, amount: number): string {
  const ch = (h: string, i: number) => parseInt(h.slice(i, i + 2), 16)
  const out = [1, 3, 5].map((i) => Math.round(ch(a, i) + (ch(b, i) - ch(a, i)) * amount))
  return `#${out.map((v) => Math.max(0, Math.min(255, v)).toString(16).padStart(2, '0')).join('')}`
}

const DARK_SURFACE = '#10163a'

/** The primary for the dark theme when none is set (the server's `dark_variant`): lightened until it stands out. */
export function darkVariant(primary: string): string {
  if (contrast(primary, DARK_SURFACE) >= 3) return primary
  let colour = primary
  for (let step = 1; step <= 11; step++) {
    if (contrast(colour, DARK_SURFACE) >= 3 && contrast(colour, onColor(colour)) >= 4.5) break
    colour = mix(primary, '#ffffff', step * 0.08)
  }
  return colour
}

export interface ContrastWarning {
  field: 'primary_color' | 'primary_color_dark'
  message: string
}

/** The pairs that may be hard to read (the server's `contrast_warnings`). */
export function contrastWarnings(b: Brand): ContrastWarning[] {
  const out: ContrastWarning[] = []
  const round = (r: number) => Math.round(r * 10) / 10
  const pairs: [ContrastWarning['field'], string, string, string][] = [
    ['primary_color', b.colors.primary, b.colors.background ?? '#f8f6f1', '#ffffff'],
    ['primary_color_dark', b.colors.primaryDark, b.colors.backgroundDark ?? '#070b24', DARK_SURFACE],
  ]
  for (const [field, fill, page, card] of pairs) {
    const label = contrast(fill, onColor(fill))
    if (label < 4.5) out.push({ field, message: `Button labels on this colour have a contrast of ${round(label)}:1; text needs 4.5:1.` })
    const onCard = contrast(fill, card)
    if (onCard < 3) out.push({ field, message: `This colour has a contrast of ${round(onCard)}:1 with the card; buttons and focus rings need 3:1.` })
    if (contrast(fill, page) < 1.5) out.push({ field, message: 'This colour is almost the same as the page background.' })
  }
  return out
}

// ── Reading the server's answer ────────────────────────────────────

/** The resolved brand as the server sends it (snake_case), checked. */
export function parseBrand(body: unknown): Brand | null {
  if (!body || typeof body !== 'object') return null
  const b = body as Record<string, unknown>
  const c = (b.colors && typeof b.colors === 'object' ? b.colors : {}) as Record<string, unknown>
  const primary = safeColor(c.primary) ?? DEFAULT_PRIMARY
  const primaryDark = safeColor(c.primary_dark) ?? darkVariant(primary)
  const productName = text(b.product_name) ?? DEFAULT_PRODUCT_NAME
  const font = oneOf<FontId>(b.font, ['default', 'system', 'humanist', 'geometric', 'serif', 'rounded', 'mono', 'custom'], 'default')
  const texts: Record<string, string> = {}
  if (b.texts && typeof b.texts === 'object') {
    for (const [k, v] of Object.entries(b.texts as Record<string, unknown>)) if (typeof v === 'string' && v.trim()) texts[k] = v
  }
  const customFontUrl = isAssetPath(b.custom_font_url) ? b.custom_font_url : null
  return {
    productName,
    name: text(b.display_name) ?? text(b.app_name) ?? productName,
    clientId: text(b.client_id),
    appName: text(b.app_name),
    organizationId: text(b.organization_id),
    organizationSlug: text(b.organization_slug),
    organizationName: text(b.organization_name),
    logoUrl: safeImageUrl(b.logo_url),
    logoDarkUrl: safeImageUrl(b.logo_dark_url),
    iconUrl: safeImageUrl(b.icon_url),
    backgroundImageUrl: safeImageUrl(b.background_image_url),
    colors: {
      primary,
      onPrimary: safeColor(c.on_primary) ?? onColor(primary),
      primaryDark,
      onPrimaryDark: safeColor(c.on_primary_dark) ?? onColor(primaryDark),
      background: safeColor(c.background),
      backgroundDark: safeColor(c.background_dark),
      accent: safeColor(c.accent),
    },
    layout: oneOf<Layout>(b.layout, ['centered', 'split', 'full_bleed'], 'centered'),
    corners: oneOf<Corners>(b.corners, ['square', 'subtle', 'rounded', 'pill'], 'rounded'),
    font: font === 'custom' && !customFontUrl ? 'default' : font,
    fontStack: FONT_STACKS[font === 'custom' && !customFontUrl ? 'default' : font],
    customFontUrl,
    buttonStyle: oneOf<ButtonStyle>(b.button_style, ['solid', 'soft', 'outline'], 'solid'),
    colorScheme: oneOf<ColorScheme>(b.color_scheme, ['auto', 'light', 'dark'], 'auto'),
    loginMessage: text(b.login_message),
    privacyUrl: safeHttpsUrl(b.privacy_url),
    termsUrl: safeHttpsUrl(b.terms_url),
    supportUrl: safeHttpsUrl(b.support_url),
    showPoweredBy: b.show_powered_by === true,
    customCssUrls: Array.isArray(b.custom_css_urls) ? b.custom_css_urls.map(safeStylesheet).filter((u): u is string => !!u) : [],
    texts,
    locale: text(b.locale) ?? 'en',
  }
}

interface Injected {
  deployment: Brand | null
  app: Brand | null
}

let injected: Injected | null = null

/** What the server put into the page (`<script type="application/json" id="lullaby-brand-data">`), read once. */
export function readInjected(): Injected {
  if (injected) return injected
  let out: Injected = { deployment: null, app: null }
  try {
    const el = typeof document !== 'undefined' ? document.getElementById('lullaby-brand-data') : null
    if (el?.textContent) {
      const data = JSON.parse(el.textContent) as { deployment?: unknown; app?: unknown }
      out = { deployment: parseBrand(data.deployment), app: parseBrand(data.app) }
    }
  } catch {
    // A page without the data (the dev server, a test) reads /branding instead.
  }
  injected = out
  return out
}

/** Forget what was read (tests). */
export function resetBrandCache() {
  injected = null
  brandOrg = null
  cache.clear()
}

const cache = new Map<string, Promise<Brand | null>>()

/** Whether `b` is the brand of `org` (an organization id or slug). */
function isOrg(b: Brand, org: string): boolean {
  return b.organizationId === org || b.organizationSlug === org
}

/**
 * The brand for `clientId` (or the deployment's) and, on an organization-scoped sign-in, `org` (an organization id or
 * slug) on top. One read per page load; a failed read is not kept.
 */
export function loadBrand(clientId = '', org = ''): Promise<Brand | null> {
  const locale = getLocale()
  // The injected brand's words are for the page's first language; after the person picks another, read it again.
  const now = knownBrand(clientId, org)
  if (now && now.locale === locale) return Promise.resolve(now)
  const key = `${clientId}\n${org}\n${locale}`
  const hit = cache.get(key)
  if (hit) return hit
  const q = new URLSearchParams()
  if (clientId) q.set('client_id', clientId)
  if (org) q.set('organization', org)
  q.set('ui_locales', locale)
  const qs = q.toString()
  const read = fetch(`/branding${qs ? `?${qs}` : ''}`)
    .then((res) => (res.ok ? res.json() : null))
    .then(parseBrand)
    .catch(() => null)
    .then((b) => {
      if (!b) cache.delete(key)
      return b
    })
  cache.set(key, read)
  return read
}

/**
 * The brand already known without a request: the one the server injected when it is for the same app (and, with
 * `org`, the same organization; without one, an organization the server chose for the page, such as an invitation's).
 */
export function knownBrand(clientId = '', org = ''): Brand | null {
  const { deployment, app } = readInjected()
  if (app && (app.clientId ?? '') === clientId && (!org || isOrg(app, org))) return app
  if (!clientId && !org) return deployment
  return null
}

/**
 * The brand of a page for `clientId` (the deployment's without one), with `org`'s on top when given. Never null: the
 * default until it is known.
 */
export function useBrand(clientId = '', org = ''): Brand {
  const locale = useLocale()
  const [brand, setBrand] = useState<Brand>(() => knownBrand(clientId, org) ?? knownBrand(clientId) ?? knownBrand('') ?? DEFAULT_BRAND)
  useEffect(() => {
    const known = knownBrand(clientId, org)
    if (known) setBrand(known)
    if (known && known.locale === locale) return
    let live = true
    void loadBrand(clientId, org).then((b) => {
      if (live && b) setBrand(b)
    })
    return () => {
      live = false
    }
  }, [clientId, org, locale])
  return brand
}

// ── The organization of a sign-in ───────────────────────────────────

let brandOrg: string | null = null
const orgListeners = new Set<() => void>()

function initialOrg(): string {
  if (typeof window === 'undefined') return ''
  return new URLSearchParams(window.location.search).get('organization')?.trim() ?? ''
}

/**
 * Put an organization's brand on the sign-in frame from now on: the identifier step found that the address signs in
 * through the organization's SSO. The `organization` URL parameter (from `/authorize`) sets it at load.
 */
export function setBrandOrganization(org: string) {
  brandOrg = org.trim()
  orgListeners.forEach((l) => l())
}

/** The organization whose brand the sign-in frame wears ('' for none). */
export function useBrandOrganization(): string {
  return useSyncExternalStore(
    (l) => {
      orgListeners.add(l)
      return () => orgListeners.delete(l)
    },
    () => brandOrg ?? initialOrg(),
    () => '',
  )
}

/** The deployment's brand (the console, the account pages, the product name). */
export function useDeploymentBrand(): Brand {
  return useBrand('')
}

/** An app's brand, or null while it loads or without an app (for the app's name and links). */
export function useClientBranding(clientId: string): Brand | null {
  const brand = useBrand(clientId)
  return clientId && brand.clientId === clientId ? brand : null
}

// ── Words ───────────────────────────────────────────────────────────

/** The operator's text for `key`, else `fallback`, with `{product}` and `{app}` filled. */
export function brandText(brand: Brand, key: string, fallback: string): string {
  // The operator's words for this language, else the catalogue's, else the English given here (lib/i18n.ts).
  const own = brand.locale === getLocale() ? brand.texts[key] : undefined
  const raw = own ?? translate(key) ?? fallback
  return raw.replaceAll('{product}', brand.productName).replaceAll('{app}', brand.appName ?? brand.productName)
}

// ── Look ────────────────────────────────────────────────────────────

/**
 * The sign-in frame's brand variables (`styles/signin-frame.css` turns them into tokens for light and dark): set on
 * the frame itself, so an app's look never leaks to the console, and a preview can show any brand.
 */
export function frameVars(b: Brand): CSSProperties {
  const vars: Record<string, string> = {
    '--b-primary': b.colors.primary,
    '--b-on-primary': b.colors.onPrimary,
    '--b-primary-dark': b.colors.primaryDark,
    '--b-on-primary-dark': b.colors.onPrimaryDark,
    '--font-sans': b.fontStack,
  }
  if (b.colors.background) vars['--brand-canvas'] = b.colors.background
  if (b.colors.backgroundDark) vars['--brand-canvas-dark'] = b.colors.backgroundDark
  if (b.colors.accent) vars['--brand-accent'] = b.colors.accent
  if (b.backgroundImageUrl) vars['--b-image'] = `url("${b.backgroundImageUrl}")`
  return vars as CSSProperties
}
