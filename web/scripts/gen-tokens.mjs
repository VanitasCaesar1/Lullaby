#!/usr/bin/env node
// Writes src/styles/tokens.css from the one token table below (docs/designs/design-system.md, sections 1–4): the
// scales (Layer 1), the semantic tokens components read (Layer 2), the few component tokens (Layer 3), the type,
// space, radius, elevation and motion scales, today's names as aliases, and the Tailwind theme (`text-caption`…,
// `rounded-1`…, `shadow-raised`…). The dark values are written once here and emitted for both the `data-theme`
// selector and the media query, so the two can't drift.
//
//   node scripts/gen-tokens.mjs           write tokens.css
//   node scripts/gen-tokens.mjs --check   fail when tokens.css is not what the table makes (npm run check:design runs it)
//
// The default accent comes from the app icon's horizon blue (#2b3fd0; dark #8fa2ff) on OKLCH lightness and chroma
// curves; the greys tint toward the icon's cream (light) and navy (dark). Status scales are fixed: a brand never
// changes them. An operator's brand replaces the accent and grey scales on the hosted frame only (lib/branding.ts).
import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const target = path.join(webRoot, 'src/styles/tokens.css')

// ── Layer 1: 12-step scales. Step jobs: 1 page, 2 subtle background, 3–5 component rest/hover/pressed, 6 border,
// 7 interactive border, 8 strong border and focus ring, 9 solid fill, 10 its hover, 11 low-contrast text,
// 12 high-contrast text.
export const scales = {
  accent: {
    light: ['#f8faff', '#f1f4fe', '#e3ebfe', '#d6e2fe', '#c8d7fe', '#b6c9fe', '#9ab4ff', '#5e81fc', '#2b3fd0', '#2230b9', '#324bc2', '#182664'],
    dark: ['#0d0f17', '#131520', '#1d223b', '#242b4c', '#2d355b', '#39416d', '#475183', '#6775b7', '#8fa2ff', '#a2b3fe', '#b6c4fd', '#e9eefe'],
  },
  // Cream (light) and navy (dark). Steps 1–8 keep the values the soft look has always used; step 6 (dividers) sits
  // lighter than 5, as the soft look's hairlines always have.
  gray: {
    light: ['#f8f6f1', '#f0ede5', '#edeae2', '#e8e4da', '#e3dfd4', '#ebe7dd', '#dcd7cb', '#8f8a7e', '#827e72', '#757165', '#4a5075', '#0c1240'],
    dark: ['#070b24', '#0b1030', '#171e4a', '#1d2556', '#222b5e', '#1b2250', '#283166', '#6571b4', '#7682c4', '#8590cc', '#aab0d6', '#f4eedf'],
  },
  // Radix's red, green, amber and blue, with step 9 dark enough for its label at 4.5:1 and steps 3 and 11 the values
  // the console has always used.
  red: {
    light: ['#fffcfc', '#fff7f7', '#fde9e9', '#ffdbdc', '#ffcdce', '#fdbdbe', '#f4a9aa', '#eb8e90', '#c62a2f', '#b3252a', '#c62a2f', '#641723'],
    dark: ['#191111', '#201314', '#3b1219', '#500f1c', '#611623', '#72232d', '#8c333a', '#b54548', '#c62a2f', '#d8393e', '#ff6369', '#ffd1d9'],
  },
  green: {
    light: ['#fbfefc', '#f4fbf6', '#def5e8', '#d6f1df', '#c4e8d1', '#adddc0', '#8eceaa', '#5bb98b', '#218358', '#1c7550', '#18794e', '#193b2d'],
    dark: ['#0e1512', '#121b17', '#113b29', '#174933', '#1b5139', '#20573e', '#28684a', '#2f7c57', '#218358', '#2a9064', '#3dd68c', '#b1f1cb'],
  },
  amber: {
    light: ['#fefdfb', '#fefbe9', '#fdf1d8', '#ffee9c', '#fbe577', '#f3d673', '#e9c162', '#e2a336', '#ffc53d', '#ffba18', '#8a5300', '#4f3422'],
    dark: ['#16120c', '#1d180f', '#3a2a0b', '#3f2700', '#4d3000', '#5c3d05', '#714f19', '#8f6424', '#ffc53d', '#ffd60a', '#f5c04a', '#ffe7b3'],
  },
  blue: {
    light: ['#fbfdff', '#f4faff', '#e6edfe', '#d5efff', '#c2e5ff', '#acd8fc', '#8ec8f6', '#5eb1ef', '#0d74ce', '#0a65b5', '#3a5bc7', '#113264'],
    dark: ['#0d1520', '#111927', '#1a2449', '#003362', '#004074', '#104d87', '#205d9e', '#2870bd', '#0d74ce', '#3b9eff', '#8da4ef', '#c2e6ff'],
  },
}

/** The label on each status solid (step 9). */
const statusLabel = { danger: ['#ffffff', '#ffffff'], success: ['#ffffff', '#ffffff'], warning: ['#1a1a22', '#1a1a22'], info: ['#ffffff', '#ffffff'] }
const statusHue = { danger: 'red', success: 'green', warning: 'amber', info: 'blue' }

// ── Layer 2: the only colour names components use. [light, dark]; a string is the same in both.
const v = (name) => `var(--lx-${name})`
export const semantic = {
  // Backgrounds and surfaces
  bg: v('gray-1'),
  'bg-subtle': v('gray-2'),
  surface: ['#ffffff', '#10163a'],
  'surface-raised': ['#ffffff', '#141b44'],
  overlay: ['#04061a', '#02030f'],
  // Neutral component backgrounds (steps 3–5) and the translucent hovers laid over any surface.
  fill: v('gray-3'),
  'fill-hover': v('gray-4'),
  'fill-pressed': v('gray-5'),
  hover: ['rgba(12, 18, 64, 0.05)', 'rgba(255, 255, 255, 0.07)'],
  'hover-strong': ['rgba(12, 18, 64, 0.09)', 'rgba(255, 255, 255, 0.12)'],
  skeleton: ['rgba(12, 18, 64, 0.07)', 'rgba(255, 255, 255, 0.07)'],
  'skeleton-strong': ['rgba(12, 18, 64, 0.12)', 'rgba(255, 255, 255, 0.12)'],
  // Text
  fg: v('gray-12'),
  'fg-muted': v('gray-11'),
  'fg-subtle': v('gray-10'),
  // Borders and focus
  border: v('gray-6'),
  'border-interactive': v('gray-7'),
  'border-strong': v('gray-8'),
  ring: v('accent-8'),
  // Accent
  solid: v('accent-9'),
  'solid-hover': v('accent-10'),
  'on-solid': ['#ffffff', '#1a1a22'],
  'accent-soft': v('accent-3'),
  'accent-soft-hover': v('accent-4'),
  'accent-fg': v('accent-11'),
  // Status: solid, its label, soft background, text.
  ...Object.fromEntries(Object.entries(statusHue).flatMap(([s, hue]) => [
    [`${s}-solid`, v(`${hue}-9`)],
    [`${s}-on-solid`, statusLabel[s]],
    [`${s}-soft`, v(`${hue}-3`)],
    [`${s}-fg`, v(`${hue}-11`)],
  ])),
  // Elevation: flat has none; raised (cards, trays), popover (menus, selects), dialog (dialogs, sheets). Dark shows
  // height as a lighter surface, so its shadows only separate.
  'shadow-raised': ['0 10px 28px rgba(12, 18, 64, 0.06), 0 1px 3px rgba(12, 18, 64, 0.06)', '0 10px 28px rgba(0, 0, 0, 0.34), 0 1px 3px rgba(0, 0, 0, 0.3)'],
  'shadow-popover': ['0 12px 32px rgba(12, 18, 64, 0.1), 0 2px 6px rgba(12, 18, 64, 0.06)', '0 12px 32px rgba(0, 0, 0, 0.45), 0 2px 6px rgba(0, 0, 0, 0.3)'],
  'shadow-dialog': ['0 24px 64px rgba(12, 18, 64, 0.16), 0 4px 12px rgba(12, 18, 64, 0.08)', '0 24px 64px rgba(0, 0, 0, 0.55), 0 4px 12px rgba(0, 0, 0, 0.35)'],
  'shadow-inset': ['inset 0 1px 2px rgba(12, 18, 64, 0.07), inset 0 -1px 0 rgba(255, 255, 255, 0.7)', 'inset 0 1px 3px rgba(0, 0, 0, 0.45), inset 0 -1px 0 rgba(255, 255, 255, 0.04)'],
  // Layer 3: the few components with tokens of their own.
  tray: [v('gray-3'), '#04061a'],
  'tray-strong': [v('gray-5'), '#04061a'],
  'input-bg': ['#ffffff', v('gray-3')],
  'shadow-action': [
    '0 6px 16px color-mix(in srgb, var(--lx-solid) 24%, transparent), 0 1px 3px color-mix(in srgb, var(--lx-solid) 20%, transparent)',
    '0 6px 16px color-mix(in srgb, var(--lx-solid) 30%, transparent), 0 1px 3px rgba(0, 0, 0, 0.3)',
  ],
}

// Today's names, kept as aliases for one release (operators' custom CSS reads them), then removed. Lullaby's own
// code uses the --lx-* names only (npm run check:design).
export const aliases = {
  '--primary-fill': v('solid'), '--on-primary': v('on-solid'), '--primary-fill-pressed': v('solid-hover'),
  '--primary-text': v('accent-fg'), '--shadow-action': v('shadow-action'),
  '--c-data': v('info-fg'), '--c-data-secondary': v('blue-9'), '--c-data-surface': v('info-soft'),
  '--c-error': v('danger-fg'), '--c-error-surface': v('danger-soft'),
  '--c-positive': v('success-fg'), '--c-positive-surface': v('success-soft'),
  '--c-warning': v('warning-fg'), '--c-warning-surface': v('warning-soft'),
  '--line-subtle': v('border'), '--line-default': v('border-interactive'), '--line-strong': v('border-strong'),
  '--surface-canvas': v('bg'), '--surface-rail': v('bg'), '--surface-raised': v('surface'), '--surface-field': v('input-bg'),
  '--surface-inset': v('input-bg'), '--surface-subtle': v('fill'), '--surface-hover': v('hover'),
  '--surface-hover-strong': v('hover-strong'), '--surface-skeleton': v('skeleton'), '--surface-skeleton-strong': v('skeleton-strong'),
  '--soft-tray': v('bg-subtle'), '--soft-recessed': v('tray-strong'), '--soft-tray-fill': v('tray'), '--soft-card': v('surface'),
  '--soft-ink': v('fg'), '--soft-ink-2': v('fg-muted'), '--soft-muted': v('fg-muted'), '--soft-line': v('border'),
  '--shadow-raised': v('shadow-raised'), '--shadow-recessed': v('shadow-inset'),
  '--text-primary': v('fg'), '--text-secondary': v('fg-muted'), '--text-tertiary': v('fg-muted'),
  // Used by the vendored parts, and never defined until now.
  '--success': v('success-fg'), '--warning': v('warning-fg'), '--radius': v('radius-3'), '--radius-element': v('radius-3'),
  '--primary': v('solid'), '--primary-foreground': v('on-solid'), '--info': v('info-fg'), '--destructive': v('danger-fg'),
  '--radius-control': v('radius-control'), '--control-compact': v('control-sm'), '--control-default': v('control-md'),
  '--control-large': v('control-lg'), '--ease-out-fluid': v('ease-out'),
}

// ── Dimensions: the same in both schemes. Density (0.9, 1, 1.1) and the radius factor are operator inputs on the
// hosted frame only; the frame sets them and these are declared again there (see the `:root, .sf` block).
const px = (n) => `${n}px`
export const space = [4, 8, 12, 16, 24, 32, 40, 48, 64]
export const radii = [4, 8, 12, 16, 24, 28]
export const dims = {
  'radius-factor': '1',
  density: '1',
  ...Object.fromEntries(space.map((n, i) => [`space-${i + 1}`, `calc(${px(n)} * var(--lx-density))`])),
  ...Object.fromEntries(radii.map((n, i) => [`radius-${i + 1}`, `calc(${px(n)} * var(--lx-radius-factor))`])),
  'radius-full': '9999px',
  // The fixed shape of a logo or app mark: it never follows the factor.
  'radius-mark': '10px',
  // Inputs follow the factor up to 16px and never become pills; buttons, segmented controls and tags are pills at
  // the soft default (the frame narrows them for square and subtle corners).
  'radius-control': 'min(calc(14px * var(--lx-radius-factor)), 16px)',
  'radius-button': 'var(--lx-radius-full)',
  'control-sm': 'calc(2.5rem * var(--lx-density))',
  'control-md': 'calc(2.75rem * var(--lx-density))',
  'control-lg': 'calc(3rem * var(--lx-density))',
  // The hosted card's field (52px) and a card's padding (18px), each times the density.
  'input-height': 'calc(3.25rem * var(--lx-density))',
  'card-padding': 'calc(18px * var(--lx-density))',
  // Motion: exits take about 70% of the enter time; nothing someone tapped eases in.
  'duration-fast': '120ms',
  'duration-base': '200ms',
  'duration-slow': '320ms',
  'duration-exit': 'calc(var(--lx-duration-base) * 0.7)',
  'ease-standard': 'cubic-bezier(0.2, 0, 0, 1)',
  'ease-out': 'cubic-bezier(0.23, 1, 0.32, 1)',
}

// ── Type: one scale. [size, line height, tracking].
export const type = {
  caption: [12, 16],
  label: [13, 18],
  'body-sm': [14, 20],
  body: [15, 22],
  input: [16, 24],
  'title-sm': [18, 24, '-0.01em'],
  title: [22, 28, '-0.01em'],
  heading: [26, 32, '-0.02em'],
  display: [32, 38, '-0.02em'],
}

const elevations = ['raised', 'popover', 'dialog', 'inset', 'action']

function decl(name, value) { return `  --${name}: ${value};` }

function schemeBlock(scheme) {
  const i = scheme === 'light' ? 0 : 1
  const lines = []
  for (const [hue, sc] of Object.entries(scales)) {
    lines.push(sc[scheme].map((hex, n) => `--lx-${hue}-${n + 1}: ${hex};`).join(' '))
  }
  const sem = Object.entries(semantic).map(([k, val]) => decl(`lx-${k}`, Array.isArray(val) ? val[i] : val))
  const al = Object.entries(aliases).map(([k, val]) => decl(k.slice(2), val))
  return [...lines.map((l) => `  ${l}`), '', ...sem, '', '  /* Aliases of today\'s names, for one release. */', ...al].join('\n')
}

/**
 * The hosted frame's brand (one scheme): the accent and grey scales from the brand's `--b-*` variables, which the server
 * writes on `.sf` for the first page (`frame_vars` in crates/api/src/brand_page.rs) and lib/branding.ts `frameVars`
 * sets on the frame, with Lullaby's own steps as the fallback; then every token derived from them declared again, so
 * it resolves against the frame's scales rather than the page's. Status scales are never branded.
 */
function frameBlock(scheme) {
  const i = scheme === 'light' ? 0 : 1
  const dark = scheme === 'dark' ? 'dark-' : ''
  const lines = []
  for (const hue of ['accent', 'gray']) {
    lines.push(scales[hue][scheme].map((hex, n) => `--lx-${hue}-${n + 1}: var(--b-${hue}-${dark}${n + 1}, ${hex});`).join(' '))
  }
  const onSolid = `  --lx-on-solid: var(--b-on-solid${scheme === 'dark' ? '-dark' : ''}, ${semantic['on-solid'][i]});`
  const sem = Object.entries(semantic)
    .map(([k, val]) => [k, Array.isArray(val) ? val[i] : val])
    .filter(([k, val]) => k !== 'on-solid' && val.includes('var('))
    .map(([k, val]) => decl(`lx-${k}`, val))
  const al = Object.entries(aliases).map(([k, val]) => decl(k.slice(2), val))
  return [...lines.map((l) => `  ${l}`), '', onSolid, ...sem, ...al].join('\n')
}

/** The dark card of a brand with its own greys: made from them, between steps 2 and 3, as Lullaby's navy card is. */
function ownGreysDark() {
  const lines = [
    decl('lx-surface', 'color-mix(in oklab, var(--lx-gray-2) 45%, var(--lx-gray-3))'),
    decl('lx-surface-raised', 'var(--lx-gray-3)'),
    decl('lx-tray', 'var(--lx-gray-1)'),
    decl('lx-tray-strong', 'var(--lx-gray-1)'),
  ]
  const own = new Set(['--lx-surface', '--lx-surface-raised', '--lx-tray', '--lx-tray-strong'].map((n) => `var(${n})`))
  const al = Object.entries(aliases).filter(([, val]) => own.has(val)).map(([k, val]) => decl(k.slice(2), val))
  return [...lines, ...al].join('\n')
}

/** The light values of the tokens `ownGreysDark` changes. */
function ownGreysLight() {
  const names = ['surface', 'surface-raised', 'tray', 'tray-strong']
  const lines = names.map((n) => decl(`lx-${n}`, semantic[n][0]))
  const own = new Set(names.map((n) => `var(--lx-${n})`))
  const al = Object.entries(aliases).filter(([, val]) => own.has(val)).map(([k, val]) => decl(k.slice(2), val))
  return [...lines, ...al].join('\n')
}

function build() {
  const out = []
  out.push(`/*
 * Lullaby's design tokens. Generated by scripts/gen-tokens.mjs from its token table: edit that, then run
 * \`node scripts/gen-tokens.mjs\`. The rules are in site/content/docs/design/ (colour, type, space and radius, elevation and
 * motion); npm run check:design fails when this file is stale.
 *
 * Layer 1  scales      --lx-accent-1…12, --lx-gray-1…12, --lx-red/green/amber/blue-1…12 (fixed)
 * Layer 2  semantics   --lx-bg, --lx-surface, --lx-fg, --lx-border, --lx-ring, --lx-solid, --lx-danger-fg …
 * Layer 3  components  --lx-tray, --lx-input-bg, --lx-shadow-action, --lx-radius-control, --lx-control-md,
 *                      --lx-input-height, --lx-card-padding …
 * Components read Layer 2 (and the few Layer 3 tokens) only.
 *
 * Light is :root; dark follows <html data-theme="dark"> (written before first paint by index.html, see
 * src/lib/color-mode.ts), or the OS when no attribute is set. \`.dark\` and \`.light\` force one scheme on a subtree
 * (the console's branding preview). The hosted sign-in frame (styles/signin-frame.css) sets an app's brand on its own
 * root; the console and account pages always wear these defaults.
 *
 * Today's names (--primary-fill, --on-primary, --soft-*, --surface-*, --text-*, --c-*) are aliases for one release.
 */
`)
  // Lullaby's tokens sit in the first cascade layer (src/index.css declares the order), so an operator's custom CSS in
  // `lullaby-tenant` can set any of them; the Tailwind theme below must stay outside any layer.
  out.push('@layer lullaby-tokens {\n')
  out.push(`:root,\n.light {\n${schemeBlock('light')}\n}\n`)
  out.push(`:root[data-theme='dark'],\n.dark {\n  color-scheme: dark;\n${schemeBlock('dark')}\n}\n`)
  out.push(`@media (prefers-color-scheme: dark) {\n  :root:not([data-theme]) {\n    color-scheme: dark;\n${schemeBlock('dark').replace(/^/gm, '  ').replace(/^ +$/gm, '')}\n  }\n}\n`)
  out.push(`.light { color-scheme: light; }\n`)
  out.push(`/*
 * The hosted sign-in frame wears its brand: the scales the server made from the brand's colours, set as --b-* on the
 * frame (light and dark), become the frame's accent and grey steps, and the tokens derived from them follow. The
 * console and the account pages never see these. The forced-light block comes last so a light preview inside a dark
 * console stays light.
 */
.sf[data-branded] {
${frameBlock('light')}
}

:root[data-theme='dark'] .sf[data-branded],
.dark .sf[data-branded],
.sf[data-branded].dark {
${frameBlock('dark')}
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) .sf[data-branded] {
${frameBlock('dark').replace(/^/gm, '  ').replace(/^ +$/gm, '')}
  }
}

/* A brand with its own greys gets a dark card made from them. */
:root[data-theme='dark'] .sf[data-branded][data-own-greys],
.dark .sf[data-branded][data-own-greys],
.sf[data-branded][data-own-greys].dark {
${ownGreysDark()}
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) .sf[data-branded][data-own-greys] {
${ownGreysDark().replace(/^/gm, '  ')}
  }
}
/* …and the light card again in a preview forced to light inside a dark console. */
:root .light .sf[data-branded][data-own-greys],
.sf[data-branded][data-own-greys].light {
${ownGreysLight()}
}
:root .light .sf[data-branded],
.sf[data-branded].light {
${frameBlock('light')}
}
`)
  out.push(`/* Dimensions and motion. Declared again on the hosted frame (.sf), which sets its own density and radius factor. */
:root,
.sf {
${Object.entries(dims).map(([k, val]) => decl(`lx-${k}`, val)).join('\n')}
}
`)
  out.push(`@media (prefers-reduced-motion: reduce) {
  :root,
  .sf {
    --lx-duration-fast: 0ms;
    --lx-duration-slow: var(--lx-duration-base);
  }
}
`)
  const theme = [
    '  /* Type: text-caption … text-display. */',
    ...Object.entries(type).flatMap(([k, [size, lh, track]]) => [
      decl(`text-${k}`, px(size)),
      decl(`text-${k}--line-height`, px(lh)),
      ...(track ? [decl(`text-${k}--letter-spacing`, track)] : []),
    ]),
    '  /* Radius: rounded-1 … rounded-6 follow the radius factor; rounded-mark is the fixed shape of a logo or app mark. */',
    ...radii.map((_, i) => decl(`radius-${i + 1}`, `var(--lx-radius-${i + 1})`)),
    decl('radius-control', 'var(--lx-radius-control)'),
    decl('radius-mark', 'var(--lx-radius-mark)'),
    '  /* Elevation: shadow-raised, shadow-popover, shadow-dialog, shadow-inset, shadow-action. */',
    ...elevations.map((e) => decl(`shadow-${e}`, `var(--lx-shadow-${e})`)),
  ]
  out.push('}\n')
  out.push(`/* The Tailwind theme, from the same table. */\n@theme inline {\n${theme.join('\n')}\n}\n`)
  out.push(`/* Tailwind's own rounded-* scale (xl 16, 2xl 24, 3xl 32), kept for the pages that still use it; the shared parts use the steps. */
@theme {
  --radius-xs: 0.125rem;
  --radius-sm: 0.25rem;
  --radius-md: 0.375rem;
  --radius-lg: 0.5rem;
  --radius-xl: 1rem;
  --radius-2xl: 1.5rem;
  --radius-3xl: 2rem;
  --radius-4xl: 2.5rem;
  --radius-5xl: 3rem;
}
`)
  return out.join('\n')
}

/** Every custom property the token file defines (check-design reads it). */
export function definedNames() {
  const names = new Set(Object.keys(aliases).map((k) => k.slice(2)))
  for (const hue of Object.keys(scales)) for (let n = 1; n <= 12; n += 1) names.add(`lx-${hue}-${n}`)
  for (const k of Object.keys(semantic)) names.add(`lx-${k}`)
  for (const k of Object.keys(dims)) names.add(`lx-${k}`)
  return names
}

/**
 * The public tokens, for contracts/tokens.txt (npm run check:contracts): every `--lx-*` token the table defines, and
 * today's names kept as aliases, marked `alias`. Name to attributes.
 */
export function publicTokens() {
  const tokens = new Map()
  for (const name of definedNames()) if (name.startsWith('lx-')) tokens.set(`--${name}`, '')
  for (const name of Object.keys(aliases)) tokens.set(name, 'alias')
  return tokens
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const css = build()
  if (process.argv.includes('--check')) {
    const current = await readFile(target, 'utf8').catch(() => '')
    if (current !== css) {
      console.error('src/styles/tokens.css is stale: run `node scripts/gen-tokens.mjs`')
      process.exit(1)
    }
  } else {
    await writeFile(target, css)
    console.log(`wrote ${path.relative(webRoot, target)}`)
  }
}
