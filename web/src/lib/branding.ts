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
export type Density = 'compact' | 'default' | 'comfortable'
export type Elevation = 'raised' | 'flush'
export type Motion = 'on' | 'off'

/** One hue's 12 steps (`#rrggbb`) and their alpha twins (`#rrggbbaa`), as the server generates them. */
export interface Scale {
  solid: string[]
  alpha: string[]
}

/** A brand's colours for one scheme: the accent and grey scales and the label on accent step 9. */
export interface SchemeScales {
  accent: Scale
  gray: Scale
  onSolid: string
  /** When step 9 was moved so a label reads on it: the colour the operator gave. */
  adjustedFrom: string | null
}

/** The scales the server made from the brand's colours (`crates/common/src/branding/color.rs`), light and dark. */
export interface BrandScales {
  light: SchemeScales
  dark: SchemeScales
}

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
  /** The CSS `font-family` for text (the server's `Font::stack`). */
  fontStack: string
  /** The CSS `font-family` for titles (the server's `Font::display_stack`): Fraunces for the default font, else `fontStack`. */
  fontDisplayStack: string
  customFontUrl: string | null
  buttonStyle: ButtonStyle
  colorScheme: ColorScheme
  /** How much room the card's parts take: a factor of 0.9, 1 or 1.1 on space and control heights. */
  density: Density
  /** The card raised on a shadow, or flush with a hairline (embedded on the operator's own background). */
  elevation: Elevation
  /** Off: the hosted pages don't animate (reduced motion in the visitor's settings always wins too). */
  motion: Motion
  /**
   * The server's accent and grey scales for this brand. Null only before the server's brand is known (the default
   * brand): the frame then wears Lullaby's own tokens, which are the same scales.
   */
  scales: BrandScales | null
  /** The custom-CSS contract the deployment's stylesheet was saved under: 1 (free-form, warned) or 2 (parts only). */
  contractVersion: number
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
/** The page behind the card when a brand sets none (gray step 1), as the server's LIGHT_PAGE and DARK_PAGE. */
export const DEFAULT_PAGE = '#f8f6f1' // design-allow: hex (mirrors the server's LIGHT_PAGE)
export const DEFAULT_PAGE_DARK = '#070b24' // design-allow: hex (mirrors the server's DARK_PAGE)
export const DEFAULT_PRIMARY = '#2b3fd0' // design-allow: hex (mirrors the server's DEFAULT_PRIMARY)
export const DEFAULT_PRIMARY_DARK = '#8fa2ff' // design-allow: hex (mirrors the server's DEFAULT_PRIMARY_DARK)

/** A font choice's stacks as the server sends them (`Font::stack` and `Font::display_stack`): text, and titles. */
export type FontStacks = { sans: string; display: string }

const DEFAULT_SANS = "'Instrument Sans Variable', 'Instrument Sans', ui-sans-serif, system-ui, sans-serif"
const choice = (sans: string): FontStacks => ({ sans, display: sans })

export const FONT_STACKS: Record<FontId, FontStacks> = {
  default: { sans: DEFAULT_SANS, display: "'Fraunces Lullaby', 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, serif" },
  system: choice("system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"),
  humanist: choice("Seravek, 'Gill Sans Nova', Ubuntu, Calibri, 'DejaVu Sans', source-sans-pro, sans-serif"),
  geometric: choice("Avenir, Montserrat, Corbel, 'URW Gothic', source-sans-pro, sans-serif"),
  serif: choice("Charter, 'Bitstream Charter', 'Sitka Text', Cambria, Georgia, serif"),
  rounded: choice("ui-rounded, 'Hiragino Maru Gothic ProN', Quicksand, Comfortaa, Manjari, 'Arial Rounded MT', 'Arial Rounded MT Bold', Calibri, source-sans-pro, sans-serif"),
  mono: choice("ui-monospace, 'Cascadia Code', 'Source Code Pro', Menlo, Consolas, 'DejaVu Sans Mono', monospace"),
  custom: choice(`'Brand Font', ${DEFAULT_SANS}`),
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
    onPrimary: '#ffffff', // design-allow: hex (the default brand's label, as the server sends it)
    primaryDark: DEFAULT_PRIMARY_DARK,
    onPrimaryDark: '#1a1a22', // design-allow: hex (the default brand's dark label, as the server sends it)
    background: null,
    backgroundDark: null,
    accent: null,
  },
  layout: 'centered',
  corners: 'rounded',
  font: 'default',
  fontStack: FONT_STACKS.default.sans,
  fontDisplayStack: FONT_STACKS.default.display,
  customFontUrl: null,
  buttonStyle: 'solid',
  colorScheme: 'auto',
  density: 'default',
  elevation: 'raised',
  motion: 'on',
  scales: null,
  contractVersion: 1,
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
// The colour maths (scales, labels, the contrast gate) is the server's alone: the console's preview asks it
// (`POST /admin/branding/preview`) rather than repeating it here. Only the label fallback for a brand the server sent
// without one is left.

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
export function onColor(hex: string): '#ffffff' | '#1a1a22' { // design-allow: hex (the two labels the server picks from)
  return contrast(hex, '#ffffff') >= contrast(hex, '#1a1a22') ? '#ffffff' : '#1a1a22' // design-allow: hex (as above)
}

const SOLID = /^#[0-9a-f]{6}$/i
const ALPHA = /^#[0-9a-f]{8}$/i

function steps(value: unknown, pattern: RegExp): string[] | null {
  if (!Array.isArray(value) || value.length !== 12) return null
  return value.every((v) => typeof v === 'string' && pattern.test(v)) ? value.map((v: string) => v.toLowerCase()) : null
}

function parseScale(value: unknown): Scale | null {
  if (!value || typeof value !== 'object') return null
  const v = value as Record<string, unknown>
  const solid = steps(v.solid, SOLID)
  const alpha = steps(v.alpha, ALPHA)
  return solid && alpha ? { solid, alpha } : null
}

function parseScheme(value: unknown): SchemeScales | null {
  if (!value || typeof value !== 'object') return null
  const v = value as Record<string, unknown>
  const accent = parseScale(v.accent)
  const gray = parseScale(v.gray)
  const onSolid = safeColor(v.on_solid)
  if (!accent || !gray || !onSolid) return null
  return { accent, gray, onSolid, adjustedFrom: safeColor(v.adjusted_from) }
}

/** The server's `scales` (snake_case), checked: twelve hex steps per hue and scheme, or null for anything else. */
export function parseScales(value: unknown): BrandScales | null {
  if (!value || typeof value !== 'object') return null
  const v = value as Record<string, unknown>
  const light = parseScheme(v.light)
  const dark = parseScheme(v.dark)
  return light && dark ? { light, dark } : null
}

// ── Reading the server's answer ────────────────────────────────────

/** The resolved brand as the server sends it (snake_case), checked. */
export function parseBrand(body: unknown): Brand | null {
  if (!body || typeof body !== 'object') return null
  const b = body as Record<string, unknown>
  const c = (b.colors && typeof b.colors === 'object' ? b.colors : {}) as Record<string, unknown>
  const primary = safeColor(c.primary) ?? DEFAULT_PRIMARY
  const primaryDark = safeColor(c.primary_dark) ?? DEFAULT_PRIMARY_DARK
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
    fontStack: FONT_STACKS[font === 'custom' && !customFontUrl ? 'default' : font].sans,
    fontDisplayStack: FONT_STACKS[font === 'custom' && !customFontUrl ? 'default' : font].display,
    customFontUrl,
    buttonStyle: oneOf<ButtonStyle>(b.button_style, ['solid', 'soft', 'outline'], 'solid'),
    colorScheme: oneOf<ColorScheme>(b.color_scheme, ['auto', 'light', 'dark'], 'auto'),
    density: oneOf<Density>(b.density, ['compact', 'default', 'comfortable'], 'default'),
    elevation: oneOf<Elevation>(b.elevation, ['raised', 'flush'], 'raised'),
    motion: oneOf<Motion>(b.motion, ['on', 'off'], 'on'),
    scales: parseScales(b.scales),
    contractVersion: b.contract_version === 2 ? 2 : 1,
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
 * The sign-in frame's brand variables, the same ones the server writes for the first page (`frame_vars` in
 * `crates/api/src/brand_page.rs`): the accent and grey scales light and dark (`--b-accent-1…12`, `--b-accent-dark-1…12`,
 * `--b-gray-*`, the alpha twins `--b-accent-a1…12` and `--b-accent-dark-a1…12`, the labels `--b-on-solid` and
 * `--b-on-solid-dark`), the page colours, the glow, the image and the font. styles/tokens.css turns them into the
 * frame's `--lx-*` tokens. They are set on the frame itself, so an app's look never leaks to the console, and a preview
 * can show any brand. A brand without scales (the default, before the server's is known) sets none: the frame wears
 * Lullaby's own.
 */
/**
 * Whether the brand's greys are its own rather than Lullaby's: then the dark card is made from them too
 * (`data-own-greys` on the frame), so a warm or neutral brand never sits on Lullaby's navy card.
 */
export function hasOwnGreys(b: Brand): boolean {
  if (!b.scales) return false
  return b.scales.light.accent.solid[8] !== DEFAULT_PRIMARY || b.scales.dark.accent.solid[8] !== DEFAULT_PRIMARY_DARK
}

export function frameVars(b: Brand): CSSProperties {
  // The faces are written for the default brand too: once the console's chunk has loaded, `:root` carries the console's
  // display face, and the frame must still say its own. `--font-sans` stays for operators' custom CSS.
  const vars: Record<string, string> = {
    '--lx-font-sans': b.fontStack,
    '--lx-font-display': b.fontDisplayStack,
    '--font-sans': b.fontStack,
  }
  if (b.scales) {
    for (const [suffix, s] of [['', b.scales.light], ['dark-', b.scales.dark]] as const) {
      for (const [hue, scale] of [['accent', s.accent], ['gray', s.gray]] as const) {
        scale.solid.forEach((hex, i) => { vars[`--b-${hue}-${suffix}${i + 1}`] = hex })
        scale.alpha.forEach((hex, i) => { vars[`--b-${hue}-${suffix}a${i + 1}`] = hex })
      }
      vars[suffix ? '--b-on-solid-dark' : '--b-on-solid'] = s.onSolid
    }
  }
  if (b.colors.background) vars['--brand-canvas'] = b.colors.background
  if (b.colors.backgroundDark) vars['--brand-canvas-dark'] = b.colors.backgroundDark
  if (b.colors.accent) vars['--brand-accent'] = b.colors.accent
  if (b.backgroundImageUrl) vars['--b-image'] = `url("${b.backgroundImageUrl}")`
  return vars as CSSProperties
}
