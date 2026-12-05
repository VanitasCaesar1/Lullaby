// Branding for the harness. The deployment's brand is chosen by MOCK_BRAND (default | acme); `/branding?client_id=`
// answers the app's brand over it for the apps listed in APP_BRANDS. The harness also injects the brand into the page
// the way the server does (`brandHead`), and serves the files under /branding/assets/ (`brandAsset`).
import { readFileSync } from 'node:fs'

const ok = (body) => ({ status: 200, body })

// The scales the server generates for each brand the harness uses (`ScaleInputs::generate`, keyed `primary|primary_dark`,
// `tint:<grey tint>` for a brand that set only a grey tint, or `default` for Lullaby's own), recorded from the Rust
// generator so the harness shows the server's colours without running it. The Rust test
// `mock_scales_json_is_what_the_generator_makes` writes the file (`UPDATE_MOCKS=1 cargo test -p lullaby-common mock_scales`)
// and fails when it is stale.
const SCALES = JSON.parse(readFileSync(new URL('./scales.json', import.meta.url), 'utf8'))

/** A brand as the server sends it: its scales (by its colours), and the contract's inputs at their defaults. */
function withScales({ scales_key: key, ...b }) {
  const c = b.colors ?? {}
  const scales = SCALES[key ?? `${c.primary}|${c.primary_dark}`] ?? SCALES.default
  return { density: 'default', elevation: 'raised', motion: 'on', contract_version: 1, ...b, scales }
}

const hex = (c) => c.repeat(64)
export const ASSETS = {
  [`/branding/assets/${hex('a')}.svg`]: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 48"><rect x="0" y="6" width="36" height="36" rx="10" fill="#0b1f4d"/><path d="M10 34 L18 14 L26 34 M13 27 H23" stroke="#fff" stroke-width="3.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/><text x="48" y="34" font-family="Avenir, Helvetica, Arial, sans-serif" font-size="26" font-weight="700" fill="#0b1f4d">Acme</text></svg>`,
  [`/branding/assets/${hex('b')}.svg`]: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 48"><rect x="0" y="6" width="36" height="36" rx="10" fill="#dbe4ff"/><path d="M10 34 L18 14 L26 34 M13 27 H23" stroke="#0b1f4d" stroke-width="3.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/><text x="48" y="34" font-family="Avenir, Helvetica, Arial, sans-serif" font-size="26" font-weight="700" fill="#eef2ff">Acme</text></svg>`,
  [`/branding/assets/${hex('c')}.svg`]: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#0b1f4d"/><path d="M20 46 L32 16 L44 46 M24.5 36 H39.5" stroke="#fff" stroke-width="5" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  [`/branding/assets/${hex('d')}.svg`]: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 1000" preserveAspectRatio="xMidYMid slice"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#14306e"/><stop offset="1" stop-color="#0b1f4d"/></linearGradient></defs><rect width="800" height="1000" fill="url(#g)"/><g fill="none" stroke="#3b5bab" stroke-opacity="0.45" stroke-width="2"><circle cx="620" cy="220" r="160"/><circle cx="620" cy="220" r="240"/><circle cx="620" cy="220" r="320"/><circle cx="620" cy="220" r="400"/></g></svg>`,
  [`/branding/assets/${hex('e')}.svg`]: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1600 1000" preserveAspectRatio="xMidYMid slice"><defs><linearGradient id="s" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#b9e6dd"/><stop offset="1" stop-color="#e9f7f2"/></linearGradient></defs><rect width="1600" height="1000" fill="url(#s)"/><path d="M0 700 C300 620 500 760 800 690 C1100 620 1300 720 1600 660 V1000 H0Z" fill="#7cc8b6"/><path d="M0 800 C350 740 600 860 900 800 C1200 740 1400 820 1600 780 V1000 H0Z" fill="#3f9f8b"/></svg>`,
}

const COLORS_DEFAULT = { primary: '#2b3fd0', on_primary: '#ffffff', primary_dark: '#8fa2ff', on_primary_dark: '#1a1a22' }

const DEFAULT = {
  product_name: 'Lullaby', display_name: 'Lullaby', colors: COLORS_DEFAULT, layout: 'centered', corners: 'rounded',
  font: 'default', font_stack: "'Instrument Sans Variable', 'Instrument Sans', ui-sans-serif, system-ui, sans-serif", button_style: 'solid',
  color_scheme: 'auto', show_powered_by: false,
}

const ACME = {
  product_name: 'Acme', display_name: 'Acme',
  logo_url: `/branding/assets/${hex('a')}.svg`, logo_dark_url: `/branding/assets/${hex('b')}.svg`, icon_url: `/branding/assets/${hex('c')}.svg`,
  background_image_url: `/branding/assets/${hex('d')}.svg`,
  colors: { primary: '#0b1f4d', on_primary: '#ffffff', primary_dark: '#7d8fbd', on_primary_dark: '#1a1a22', background: '#f4f6fb', background_dark: '#0d1222' },
  layout: 'split', corners: 'subtle', font: 'geometric',
  font_stack: "Avenir, Montserrat, Corbel, 'URW Gothic', source-sans-pro, sans-serif", button_style: 'solid', color_scheme: 'auto',
  login_message: 'Everything your team ships, in one place.',
  privacy_url: 'https://acme.example/privacy', terms_url: 'https://acme.example/terms', support_url: 'https://acme.example/help',
  show_powered_by: false,
  texts: { 'sign_in.title': 'Welcome to {product}', 'sign_in.subtitle': 'Sign in with your work email' },
}

/** Per-app brands over the deployment's. brand-pale, brand-ink and brand-neon are the visual run's awkward samples. */
const sample = (id, name, primary, onPrimary, primaryDark, onPrimaryDark) => (d) => ({
  ...d, client_id: id, app_name: name, display_name: name,
  colors: { ...d.colors, primary, on_primary: onPrimary, primary_dark: primaryDark, on_primary_dark: onPrimaryDark },
})
const APP_BRANDS = {
  // A grey tint only: Lullaby's accent step 9 (so no own accent, and the frame keeps the cream and navy primary), the
  // greys generated from the tint (scales.json key `tint:<hex>`).
  'brand-tint': (d) => ({ ...d, client_id: 'brand-tint', app_name: 'Tinted', display_name: 'Tinted', scales_key: 'tint:#c08040' }),
  // Saved `pill` corners and nothing else: the card and fields keep the radii that choice always had.
  'brand-pill': (d) => ({ ...d, client_id: 'brand-pill', app_name: 'Pill', display_name: 'Pill', corners: 'pill' }),
  'brand-pale': sample('brand-pale', 'Sunbeam', '#f6e27a', '#1a1a22', '#f6e27a', '#1a1a22'),
  'brand-ink': sample('brand-ink', 'Inkwell', '#111114', '#ffffff', '#e4e4e8', '#1a1a22'),
  'brand-neon': sample('brand-neon', 'Voltage', '#39ff14', '#1a1a22', '#39ff14', '#1a1a22'),
  'brand-demo': (d) => ({
    ...d, client_id: 'brand-demo', app_name: 'Northwind', display_name: 'Northwind',
    colors: { ...d.colors, primary: '#0f766e', on_primary: '#ffffff', primary_dark: '#2dd4bf', on_primary_dark: '#1a1a22' },
    login_message: 'Sign in with your Northwind account.',
  }),
  'acme-web': (d) => ({
    ...d, client_id: 'acme-web', app_name: 'Acme Field', display_name: 'Acme Field',
    logo_url: undefined, logo_dark_url: undefined,
    background_image_url: `/branding/assets/${hex('e')}.svg`,
    colors: { primary: '#0f766e', on_primary: '#ffffff', primary_dark: '#2dd4bf', on_primary_dark: '#1a1a22', background: '#eef7f4', background_dark: '#0b1a17' },
    layout: 'full_bleed', corners: 'pill', button_style: 'soft', font: 'rounded',
    font_stack: "ui-rounded, 'Hiragino Maru Gothic ProN', Quicksand, Comfortaa, Manjari, 'Arial Rounded MT', 'Arial Rounded MT Bold', Calibri, source-sans-pro, sans-serif",
    login_message: 'Field reports, from anywhere.', texts: { ...(d.texts ?? {}), 'sign_in.subtitle_app': 'to file your report in {app}' },
  }),
}

export function deploymentBrand() {
  return withScales(process.env.MOCK_BRAND === 'acme' ? ACME : DEFAULT)
}

export function brandFor(clientId) {
  const d = deploymentBrand()
  const app = clientId && APP_BRANDS[clientId]
  return app ? withScales(app(d)) : d
}

const TEXT_KEYS = [
  ['sign_in.title', 'Sign in', 'Heading', 'Sign in'], ['sign_in.subtitle', 'Sign in', 'Line under the heading (no app)', ''],
  ['sign_in.subtitle_app', 'Sign in', 'Line under the heading (signing in to an app)', 'to continue to {app}'],
  ['sign_in.submit', 'Sign in', 'Button', 'Continue'], ['sign_in.create_account', 'Sign in', 'Link to create an account', 'Create account'],
  ['sign_up.title', 'Sign up', 'Heading', 'Create your account'], ['sign_up.submit', 'Sign up', 'Button', 'Create account'],
  ['code.title_email', 'Code', 'Heading (email code)', 'Verify your email'], ['mfa.title', 'Two-step verification', 'Heading', '2-step verification'],
  ['email.email_code.subject', 'Emails', 'Email code: subject', 'Your {product} sign-in code'], ['email.email_code.intro', 'Emails', 'Email code: opening line', ''],
  ['email.footer', 'Emails', 'Footer line of every email', 'This email was sent by {product}'],
].map(([key, group, label, d]) => ({ key, group, label, default: d, placeholders: key.startsWith('email') || key.startsWith('device') ? ['{product}'] : ['{product}', '{app}'] }))

const FONTS = [
  ['default', 'Instrument Sans and Fraunces (bundled)'], ['system', 'System UI'], ['humanist', 'Humanist sans'], ['geometric', 'Geometric sans'],
  ['serif', 'Serif'], ['rounded', 'Rounded'], ['mono', 'Monospace'], ['custom', 'Uploaded font'],
].map(([id, label]) => ({ id, label, stack: '' }))

function adminView() {
  const acme = process.env.MOCK_BRAND === 'acme'
  return {
    settings: acme ? {
      product_name: 'Acme', logo_url: ACME.logo_url, logo_dark_url: ACME.logo_dark_url, icon_url: ACME.icon_url,
      primary_color: '#0b1f4d', background_color: '#f4f6fb', background_color_dark: '#0d1222', layout: 'split',
      background_image_url: ACME.background_image_url, corners: 'subtle', font: 'geometric', login_message: ACME.login_message,
      privacy_url: ACME.privacy_url, terms_url: ACME.terms_url, support_url: ACME.support_url, show_powered_by: false,
    } : {},
    texts: acme ? { en: ACME.texts } : {},
    defaults: { product_name: 'Lullaby' },
    resolved: deploymentBrand(),
    warnings: [],
    css_warnings: [],
    text_keys: TEXT_KEYS,
    fonts: FONTS,
    updated_at: acme ? '2026-11-27T04:10:00Z' : null,
    updated_by: null,
  }
}

/** An organization's brand (Northwind): its colours and logo over the deployment's. */
export function orgBrand(clientId) {
  const base = clientId ? brandFor(clientId) : deploymentBrand()
  return withScales({
    ...base,
    display_name: clientId ? base.display_name : 'Northwind Health',
    organization_id: 'o-1', organization_slug: 'northwind', organization_name: 'Northwind Health',
    login_message: 'Northwind staff sign-in',
    colors: { ...base.colors, primary: '#7c2d12', on_primary: '#ffffff', primary_dark: '#fb923c', on_primary_dark: '#1a1a22', background: '#fff7ed' },
  })
}

/**
 * `POST …/branding/preview`: the brand with the draft's settings over `base`, its scales the recorded ones for the
 * draft's colours (Lullaby's own for a colour the harness has none for), and what saving would refuse. A page colour
 * of #9aa0b0 shows the contrast gate; `.sf__card` in the CSS shows the contract's warning.
 */
function previewOf(base, settings = {}) {
  const colors = { ...base.colors }
  if (settings.primary_color) colors.primary = settings.primary_color
  if (settings.primary_color_dark) colors.primary_dark = settings.primary_color_dark
  if (settings.background_color) colors.background = settings.background_color
  if (settings.background_color_dark) colors.background_dark = settings.background_color_dark
  const resolved = withScales({ ...base, ...settings, colors, scales: undefined })
  const gate = settings.background_color === '#9aa0b0'
    ? [{ field: 'background_color', message: 'Links in this colour reach 2.9:1 against the page; they need 4.5:1', ratio: 2.9, required: 4.5, suggestion: '#e4e6ec' }]
    : []
  const css = settings.custom_css ?? ''
  const css_warnings = css.includes('.sf__card')
    ? [{ line: 1, found: '.sf__card', message: 'Class selectors are not part of the contract: select the part instead', replacement: '[data-lx-part="card"]' }]
    : []
  return { resolved, warnings: [], gate, css_warnings, css_refused: [] }
}

function orgView(id) {
  return {
    organization_id: id, organization_name: 'Northwind Health',
    settings: { product_name: 'Northwind Health', primary_color: '#7c2d12', primary_color_dark: '#fb923c', background_color: '#fff7ed', login_message: 'Northwind staff sign-in', support_url: 'https://help.northwind.example' },
    fields: ['logo_url', 'logo_dark_url', 'icon_url', 'primary_color', 'primary_color_dark', 'background_color', 'background_color_dark', 'accent_color', 'login_message', 'support_url'],
    inherited: deploymentBrand(), resolved: orgBrand(null), warnings: [], updated_at: '2026-11-27T04:20:00Z',
  }
}

export const brandingRoutes = [
  ['GET', /^\/branding$/, (_m, { search }) => {
    const q = new URLSearchParams(search)
    return ok(q.get('organization') ? orgBrand(q.get('client_id')) : brandFor(q.get('client_id')))
  }],
  ['GET', /^\/admin\/organizations\/([^/]+)\/branding$/, (m) => ok(orgView(m[1]))],
  ['GET', /^\/organizations\/([^/]+)\/branding$/, (m) => ok(orgView(m[1]))],
  ['GET', /^\/admin\/branding$/, () => ok(adminView())],
  ['PUT', /^\/admin\/branding$/, () => ok(adminView())],
  ['DELETE', /^\/admin\/branding$/, () => ok(adminView())],
  ['POST', /^\/admin\/branding\/preview$/, (_m, { body }) => ok(previewOf(deploymentBrand(), body?.settings))],
  ['POST', /^\/admin\/clients\/([^/]+)\/branding\/preview$/, (m, { body }) => ok(previewOf(brandFor(decodeURIComponent(m[1])), body?.settings))],
  ['GET', /^\/admin\/branding\/assets$/, () => ok({ assets: [], limits: { image_bytes: 524288, font_bytes: 1048576, files: 200 } })],
  ['GET', /^\/admin\/clients\/([^/]+)\/branding$/, (m) => {
    const id = decodeURIComponent(m[1])
    const own = id === 'acme-web'
    return ok({
      client_id: id, app_name: own ? 'Acme Web' : 'Analytics',
      settings: own ? { product_name: 'Acme Field', primary_color: '#0f766e', primary_color_dark: '#2dd4bf', layout: 'full_bleed', background_image_url: `/branding/assets/${hex('e')}.svg`, corners: 'pill', button_style: 'soft', font: 'rounded', login_message: 'Field reports, from anywhere.' } : {},
      inherited: { ...deploymentBrand(), client_id: id, app_name: own ? 'Acme Web' : 'Analytics', display_name: own ? 'Acme Web' : 'Analytics' },
      resolved: brandFor(id), warnings: [], css_warnings: [], updated_at: own ? '2026-11-27T04:20:00Z' : null,
    })
  }],
]

/** The brand's variables on the hosted frame, as `frame_vars` in crates/api/src/brand_page.rs writes them. */
function frameVars(b) {
  let v = ''
  for (const [suffix, s] of [['', b.scales.light], ['dark-', b.scales.dark]]) {
    for (const hue of ['accent', 'gray']) {
      s[hue].solid.forEach((hex, i) => { v += `--b-${hue}-${suffix}${i + 1}:${hex};` })
      s[hue].alpha.forEach((hex, i) => { v += `--b-${hue}-${suffix}a${i + 1}:${hex};` })
    }
    v += `${suffix ? '--b-on-solid-dark' : '--b-on-solid'}:${s.on_solid};`
  }
  if (b.colors.background) v += `--brand-canvas:${b.colors.background};`
  if (b.colors.background_dark) v += `--brand-canvas-dark:${b.colors.background_dark};`
  if (b.colors.accent) v += `--brand-accent:${b.colors.accent};`
  // `Font::display_stack`: Fraunces for the default font, the brand's own stack otherwise.
  const display = b.font === 'default' ? "'Fraunces Lullaby', 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, serif" : b.font_stack
  return `${v}--lx-font-sans:${b.font_stack};--lx-font-display:${display};--font-sans:${b.font_stack};`
}

/**
 * What the server writes into <head> for a page: on a hosted page the brand's variables on the frame (`.sf`), and the
 * brand data. The console and the account pages get no brand styles: they wear Lullaby's own tokens.
 */
export function brandHead(pathname, clientId) {
  const d = deploymentBrand()
  const hosted = !pathname.startsWith('/dashboard') && !pathname.startsWith('/account')
  const app = hosted && clientId && APP_BRANDS[clientId] ? brandFor(clientId) : null
  const style = hosted ? `<style id="lullaby-brand">.sf{${frameVars(app ?? d)}}</style>` : ''
  const json = JSON.stringify({ deployment: d, app }).replace(/</g, '\\u003c')
  return `${style}<script type="application/json" id="lullaby-brand-data">${json}</script>`
}

export function brandAsset(pathname) {
  const svg = ASSETS[pathname]
  return svg ? { contentType: 'image/svg+xml', body: svg } : null
}
