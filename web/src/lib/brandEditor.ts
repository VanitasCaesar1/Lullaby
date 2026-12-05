/**
 * The console's branding editor: what it reads (`GET /admin/branding`, `GET /admin/clients/:id/branding`), the draft
 * it edits, the brand the live preview shows for that draft, the checks it runs before asking for a proof, and the
 * body it saves. The server checks everything again (`crates/api/src/handlers/branding_admin.rs`).
 *
 * A field left empty in the editor inherits: from `[branding]` in config.toml for the deployment, from the deployment
 * (and the app's registration) for an app. Saving or resetting needs a `console_branding_change` step-up proof.
 */
import type { StepUpPurpose } from '@/lib/api/console'
import {
  DEFAULT_BRAND, FONT_STACKS, isAssetPath, parseBrand, safeColor, safeHttpsUrl, safeImageUrl,
  type Brand, type ButtonStyle, type ColorScheme, type Corners, type Density, type Elevation, type FontId, type Layout,
  type Motion,
} from '@/lib/branding'

export const CHANGE_PURPOSE: StepUpPurpose = 'console_branding_change'

/** The fields of a brand layer, as the API names them. */
export interface BrandSettings {
  product_name?: string
  logo_url?: string
  logo_dark_url?: string
  icon_url?: string
  primary_color?: string
  primary_color_dark?: string
  background_color?: string
  background_color_dark?: string
  /** Deprecated and ignored: kept so a saved value round-trips; the editor no longer shows it. */
  accent_color?: string
  /** `#rrggbb` the greys lean toward; empty: the primary's hue. */
  gray_tint?: string
  density?: Density
  elevation?: Elevation
  motion?: Motion
  background_image_url?: string
  layout?: Layout
  corners?: Corners
  font?: FontId
  custom_font_url?: string
  button_style?: ButtonStyle
  color_scheme?: ColorScheme
  login_message?: string
  privacy_url?: string
  terms_url?: string
  support_url?: string
  show_powered_by?: boolean
  custom_css?: string
}

export type TextField = keyof BrandSettings
export type Texts = Record<string, Record<string, string>>

export interface TextKey {
  key: string
  group: string
  label: string
  default: string
  placeholders: string[]
}

export interface FontOption {
  id: FontId
  label: string
  stack: string
}

export interface ServerWarning {
  field: string
  message: string
}

/**
 * A custom CSS rule the part contract finds fault with (`css::CssIssue`): where it is, what it is, and the part
 * selector to use instead when one is known.
 */
export interface CssIssue {
  line: number
  found: string
  message: string
  replacement?: string
}

/**
 * The save-time contrast gate's refusal of one pair (`GateProblem`): the field to change, the measured and required
 * ratios, and for a page colour the nearest one that passes.
 */
export interface GateProblem {
  field: string
  message: string
  ratio: number
  required: number
  suggestion?: string
}

/**
 * `POST /admin/branding/preview` and `/admin/clients/:id/branding/preview`: the brand the draft would make, resolved by
 * the server (its scales and labels), with what saving would warn about or refuse.
 */
export interface BrandPreviewAnswer {
  resolved: unknown
  warnings: ServerWarning[]
  /** What saving would refuse for contrast (empty: it passes). */
  gate: GateProblem[]
  css_warnings: CssIssue[]
  /** What saving would refuse in the custom CSS under the layer's contract. */
  css_refused: CssIssue[]
}

export interface DeploymentBrandingView {
  settings: BrandSettings
  texts: Texts
  defaults: BrandSettings
  resolved: unknown
  warnings: ServerWarning[]
  /** Custom CSS rules the part contract will refuse, with the part to use instead. */
  css_warnings?: CssIssue[]
  text_keys: TextKey[]
  fonts: FontOption[]
  updated_at: string | null
}

export interface AppBrandingView {
  client_id: string
  app_name: string
  settings: BrandSettings
  inherited: unknown
  resolved: unknown
  warnings: ServerWarning[]
  css_warnings?: CssIssue[]
  updated_at: string | null
}

export interface BrandAsset {
  id: string
  url: string
  content_type: string
  byte_size: number
  created_at: string
  in_use: boolean
}

/** What the editor holds: every text field as a string (empty: inherit), the switches as they are. */
export interface Draft {
  settings: BrandSettings
  /** Overrides of the language being edited (`en` unless the editor picked another). */
  texts: Record<string, string>
}

export const STRING_FIELDS: TextField[] = [
  'product_name', 'logo_url', 'logo_dark_url', 'icon_url', 'primary_color', 'primary_color_dark', 'background_color',
  'background_color_dark', 'accent_color', 'gray_tint', 'background_image_url', 'custom_font_url', 'login_message', 'privacy_url',
  'terms_url', 'support_url', 'custom_css',
]

/** The draft a saved layer starts as. */
export function draftOf(settings: BrandSettings, texts?: Texts, locale = 'en'): Draft {
  return { settings: { ...settings }, texts: { ...(texts?.[locale] ?? {}) } }
}

/** The body `PUT` sends: empty fields left out (they inherit), texts left out when empty; other languages kept. */
export function saveBody(draft: Draft, saved?: Texts, locale = 'en'): { settings: BrandSettings; texts?: Texts } {
  const settings: BrandSettings = {}
  for (const [k, v] of Object.entries(draft.settings) as [TextField, BrandSettings[TextField]][]) {
    if (v === undefined || v === null) continue
    if (typeof v === 'string') {
      const t = k === 'custom_css' ? v : v.trim()
      if (!t.trim()) continue
      ;(settings as Record<string, unknown>)[k] = t
    } else {
      ;(settings as Record<string, unknown>)[k] = v
    }
  }
  const mine: Record<string, string> = {}
  for (const [k, v] of Object.entries(draft.texts)) if (v.trim()) mine[k] = v.trim()
  const texts: Texts = { ...(saved ?? {}) }
  if (Object.keys(mine).length) texts[locale] = mine
  else delete texts[locale]
  return { settings, texts }
}

/** Whether the draft differs from what is saved. */
export function isDirty(draft: Draft, settings: BrandSettings, texts?: Texts, locale = 'en'): boolean {
  return JSON.stringify(saveBody(draft, texts, locale)) !== JSON.stringify(saveBody(draftOf(settings, texts, locale), texts, locale))
}

const PRODUCT_NAME_MAX = 64

/** Problems the server would refuse, by field: shown beside the field before a proof is asked for. */
export function draftProblems(draft: Draft): Partial<Record<TextField | 'texts', string>> {
  const out: Partial<Record<TextField | 'texts', string>> = {}
  const s = draft.settings
  const name = s.product_name?.trim()
  if (name) {
    if (name.length > PRODUCT_NAME_MAX) out.product_name = 'At most 64 characters'
    else if (/[:\u0000-\u001f]/.test(name)) out.product_name = 'No colon: authenticator apps show the name before one'
  }
  for (const f of ['primary_color', 'primary_color_dark', 'background_color', 'background_color_dark', 'accent_color', 'gray_tint'] as const) {
    const v = s[f]?.trim()
    if (v && !safeColor(v)) out[f] = 'A colour as #rrggbb'
  }
  for (const f of ['logo_url', 'logo_dark_url', 'icon_url', 'background_image_url'] as const) {
    const v = s[f]?.trim()
    if (v && !safeImageUrl(v)) out[f] = 'Upload an image, or give an https address'
  }
  for (const f of ['privacy_url', 'terms_url', 'support_url'] as const) {
    const v = s[f]?.trim()
    if (v && !safeHttpsUrl(v)) out[f] = 'An https address'
  }
  if (s.font === 'custom' && !isAssetPath(s.custom_font_url?.trim())) out.custom_font_url = 'Upload a WOFF or WOFF2 font'
  const message = s.login_message?.trim()
  if (message && (message.length > 280 || /[<>]/.test(message))) out.login_message = 'One line of plain text, at most 280 characters'
  const css = s.custom_css ?? ''
  if (css.length > 32 * 1024) out.custom_css = 'At most 32 KB'
  else if (/@import|\\|<|expression\(|javascript:/i.test(css)) out.custom_css = 'No @import, backslashes, < or script: the server refuses them'
  for (const [k, v] of Object.entries(draft.texts)) {
    if (/[<>]/.test(v)) out.texts = `${k}: plain text only`
  }
  return out
}

function pick(value: string | undefined): string | null | undefined {
  if (value === undefined) return undefined
  return value.trim() ? value.trim() : undefined
}

/**
 * `settings` over `under`, as the server layers them: a field set wins. `app` names the page for an app (its name, not
 * the product's). The colours are taken as given: the scales, the labels and a dark primary made from the light one
 * are the server's work, and the preview takes them from `POST …/branding/preview` (see `withServerColours`).
 */
export function layerBrand(under: Brand, settings: BrandSettings, opts: { app?: boolean; texts?: Record<string, string> } = {}): Brand {
  const b: Brand = { ...under, colors: { ...under.colors }, texts: { ...under.texts, ...(opts.texts ?? {}) } }
  const s = settings
  const name = pick(s.product_name)
  if (name) {
    if (opts.app) b.name = name
    else {
      b.productName = name
      if (!b.appName) b.name = name
    }
  }
  const img = (v: string | undefined) => (pick(v) !== undefined ? safeImageUrl(pick(v)) : undefined)
  for (const [field, key] of [['logo_url', 'logoUrl'], ['logo_dark_url', 'logoDarkUrl'], ['icon_url', 'iconUrl'], ['background_image_url', 'backgroundImageUrl']] as const) {
    const v = img(s[field])
    if (v !== undefined && v !== null) b[key] = v
  }
  b.colors.primary = safeColor(pick(s.primary_color)) ?? b.colors.primary
  b.colors.primaryDark = safeColor(pick(s.primary_color_dark)) ?? b.colors.primaryDark
  b.colors.background = safeColor(pick(s.background_color)) ?? b.colors.background
  b.colors.backgroundDark = safeColor(pick(s.background_color_dark)) ?? b.colors.backgroundDark
  b.colors.accent = safeColor(pick(s.accent_color)) ?? b.colors.accent
  if (s.layout) b.layout = s.layout
  if (s.corners) b.corners = s.corners
  if (s.button_style) b.buttonStyle = s.button_style
  if (s.color_scheme) b.colorScheme = s.color_scheme
  if (s.density) b.density = s.density
  if (s.elevation) b.elevation = s.elevation
  if (s.motion) b.motion = s.motion
  if (s.font) {
    const fontUrl = isAssetPath(pick(s.custom_font_url)) ? (pick(s.custom_font_url) as string) : null
    b.font = s.font === 'custom' && !fontUrl ? 'default' : s.font
    b.customFontUrl = b.font === 'custom' ? fontUrl : null
    b.fontStack = FONT_STACKS[b.font].sans
    b.fontDisplayStack = FONT_STACKS[b.font].display
  }
  const message = pick(s.login_message)
  if (message) b.loginMessage = message
  for (const [field, key] of [['privacy_url', 'privacyUrl'], ['terms_url', 'termsUrl'], ['support_url', 'supportUrl']] as const) {
    const v = pick(s[field])
    if (v && safeHttpsUrl(v)) b[key] = safeHttpsUrl(v)
  }
  if (typeof s.show_powered_by === 'boolean') b.showPoweredBy = s.show_powered_by
  return b
}

/** The brand `[branding]` in config.toml gives (under the deployment's own). */
export function defaultsBrand(defaults: BrandSettings): Brand {
  return layerBrand(DEFAULT_BRAND, defaults)
}

/** The brand the preview shows for the deployment's draft. */
export function previewDeployment(view: DeploymentBrandingView, draft: Draft): Brand {
  return layerBrand(defaultsBrand(view.defaults), draft.settings, { texts: draft.texts })
}

/** The brand the preview shows for an app's draft: the app's draft over what it inherits. */
export function previewApp(view: AppBrandingView, draft: Draft): Brand {
  const inherited = parseBrand(view.inherited) ?? DEFAULT_BRAND
  return layerBrand(inherited, draft.settings, { app: true })
}

/**
 * The preview's brand: the draft's layout, words and pictures as they are typed (`local`), with the colours the
 * server resolved for that draft (`server`: its scales, labels and page colours). Until the server has answered, the
 * frame wears the last colours it was given.
 */
export function withServerColours(local: Brand, server: Brand | null): Brand {
  if (!server) return local
  return { ...local, colors: server.colors, scales: server.scales }
}

/** The text keys grouped for the editor, in the server's order. */
export function groupedKeys(keys: TextKey[]): [string, TextKey[]][] {
  const groups = new Map<string, TextKey[]>()
  for (const k of keys) groups.set(k.group, [...(groups.get(k.group) ?? []), k])
  return [...groups.entries()]
}

/** A file size for people: `68 B`, `12 KB`, `1.0 MB`. */
export function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

export const LAYOUTS: { value: Layout; label: string }[] = [
  { value: 'centered', label: 'Centred' },
  { value: 'split', label: 'Split' },
  { value: 'full_bleed', label: 'Full page' },
]
export const CORNERS: { value: Corners; label: string }[] = [
  { value: 'square', label: 'Square' },
  { value: 'subtle', label: 'Subtle' },
  { value: 'rounded', label: 'Rounded' },
  { value: 'pill', label: 'Pill' },
]
export const BUTTONS: { value: ButtonStyle; label: string }[] = [
  { value: 'solid', label: 'Solid' },
  { value: 'soft', label: 'Soft' },
  { value: 'outline', label: 'Outline' },
]
export const DENSITIES: { value: Density; label: string }[] = [
  { value: 'compact', label: 'Compact' },
  { value: 'default', label: 'Default' },
  { value: 'comfortable', label: 'Comfortable' },
]
export const ELEVATIONS: { value: Elevation; label: string }[] = [
  { value: 'raised', label: 'Raised' },
  { value: 'flush', label: 'Flush' },
]
export const MOTIONS: { value: Motion; label: string }[] = [
  { value: 'on', label: 'On' },
  { value: 'off', label: 'Off' },
]
export const SCHEMES: { value: ColorScheme; label: string }[] = [
  { value: 'auto', label: 'Visitor’s choice' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
]
