// The night design system's rules for `npm run check:design` (docs/designs/night-design-system.md, "The checks"). They
// live here, apart from check-design.mjs, so each can be tested on a sample violation (check-design-rules.test.mjs).
// Every rule skips the generated `styles/tokens.css`; `rel` is a path under `src/`, with forward slashes.
import { createHash } from 'node:crypto'

/** The files that may set text in Fraunces: the parts that draw the title steps. */
export const FACE_FILES = [
  'components/soft/soft-kit.tsx',
  'components/shadcn/dialog.tsx',
  'components/shadcn/sheet.tsx',
  'components/Logo.tsx',
  'components/auth/SignInFrame.tsx',
]
/** The three files that may name the lit colour: the shell's mark, the moon, and the sky panel's glow. */
export const LIT_FILES = ['components/Sidebar.tsx', 'components/art/HalftoneMoon.tsx', 'components/art/SkyPanel.tsx']
/** Who may read the primary tokens. */
export const PRIMARY_FILES = ['components/shadcn/button.tsx', 'styles/signin-frame.css']
/** Who may read the website's own values. */
export const SITE_FILES = ['components/art/SkyPanel.tsx', 'components/soft/soft-kit.tsx']
/** Who may import the moon, the sky panel and the console's font file. */
export const MOON_IMPORTERS = ['components/art/SkyPanel.tsx', 'components/Sidebar.tsx']
export const PANEL_IMPORTERS = ['components/shell/page-frame.tsx']
export const SHELL_FONT_IMPORTERS = ['components/shell/AppShell.tsx']

/** The two hosted font files, by name; the console's `fraunces-full` sits beside them and is not counted. */
export const HOSTED_FONTS = ['instrument-sans-latin', 'fraunces-lullaby']
/** The console's full variable Fraunces: hashed like the hosted two, outside their byte budget, loaded only by the shell. */
export const CONSOLE_FONTS = ['fraunces-full']
/** Manrope's 24,836 bytes plus the 60 KB (61,440 bytes) the hosted pages may add. */
export const FONT_BUDGET = 86_276

const FACE = /(?<![\w-])font-(display|serif)(?![\w:-])/g
const WEIGHT = /(?<![\w-])font-(semibold|bold)(?![\w-])/
const RAW_FONT = /(?<![\w-])!?font-\[(?!inherit\])[^\]]*\]|\[font-family:(?!inherit\])[^\]]*\]/g
const RAW_FAMILY = /(?<!\[)font-family(?!\s*:\s*inherit)/g
const LIT = /--lx-lit\b/g
const PRIMARY = /--lx-(?:primary|primary-hover|on-primary)\b/g
const SITE = /--lx-site-/g
const TW_RADIUS = /(?<![\w-])rounded-(?:xl|2xl|3xl)(?![\w-])/g

/** The quoted string (or template) that holds `index`, for "the same class string". */
function stringAround(text, index) {
  let start = index
  while (start > 0 && !'\'"`'.includes(text[start - 1])) start -= 1
  const quote = text[start - 1]
  let end = index
  while (end < text.length && text[end] !== quote) end += 1
  return text.slice(start, end)
}

/**
 * The violations of the night rules in one source file: [{ rule, index, message }]. `rule` is one of `face`, `lit`,
 * `primary`, `radius-name`, `site-token` and `import`.
 */
export function nightViolations(rel, text) {
  if (rel === 'styles/tokens.css') return []
  const tsx = rel.endsWith('.tsx')
  const out = []
  const flag = (rule, index, message) => out.push({ rule, index, message })
  const outside = (re, allowed, rule, say) => {
    if (allowed.includes(rel)) return
    for (const m of text.matchAll(re)) flag(rule, m.index, say(m[0]))
  }

  if (tsx) {
    outside(FACE, FACE_FILES, 'face', (m) => `${m}: Fraunces is drawn only by ${FACE_FILES.map((f) => f.split('/').pop()).join(', ')} (the title steps); use a type step`)
    // `font-display` is never next to a bold weight: the face is one static weight, and a faked bold looks wrong.
    for (const m of text.matchAll(FACE)) {
      if (m[1] === 'display' && WEIGHT.test(stringAround(text, m.index))) flag('face', m.index, 'font-display with font-semibold or font-bold: the title face is weight 500')
    }
    for (const m of text.matchAll(RAW_FONT)) flag('face', m.index, `${m[0]}: set a face with a font-display, font-sans or font-mono class, not a raw font`)
    // The one @font-face for an operator's uploaded font names a family; nothing else may.
    if (rel !== 'components/auth/SignInFrame.tsx') {
      for (const m of text.matchAll(RAW_FAMILY)) flag('face', m.index, 'font-family in a component: the faces come from --lx-font-sans, --lx-font-display and --lx-font-mono')
    }
    outside(TW_RADIUS, [], 'radius-name', (m) => `${m}: use a radius step, not Tailwind's own name (xl is rounded-3, 2xl is rounded-4, 3xl is rounded-5)`)
  }

  outside(LIT, LIT_FILES, 'lit', () => '--lx-lit (gold) is Lullaby\'s lit colour: only Sidebar.tsx, HalftoneMoon.tsx and SkyPanel.tsx may use it, never a page\'s content')
  outside(PRIMARY, PRIMARY_FILES, 'primary', (m) => `${m}: only shadcn/button.tsx and signin-frame.css read the primary; use --lx-solid for a selection or a fill`)
  outside(SITE, SITE_FILES, 'site-token', (m) => `${m}: the website's own values are read only by SkyPanel.tsx and soft-kit.tsx`)

  if (/\.(tsx?|css)$/.test(rel)) {
    const importFrom = /(?:from\s+|import\s+)['"]([^'"]+)['"]/g
    for (const m of text.matchAll(importFrom)) {
      const spec = m[1]
      const need = (allowed, what) => { if (!allowed.includes(rel)) flag('import', m.index, `${what}: ${allowed.join(' or ')} only`) }
      if (/(?:^|\/)HalftoneMoon$/.test(spec)) need(MOON_IMPORTERS, 'HalftoneMoon is imported by SkyPanel.tsx and Sidebar.tsx')
      else if (/(?:^|\/)SkyPanel$/.test(spec)) need(PANEL_IMPORTERS, 'SkyPanel is drawn by the page frame')
      else if (/shell-fonts\.css$/.test(spec)) need(SHELL_FONT_IMPORTERS, 'shell-fonts.css loads the console\'s Fraunces, for the shell')
    }
  }
  return out
}

/**
 * The fonts' problems: [message]. `files` is [{ name, bytes }] for the files in public/fonts. Each named font (the two hosted ones and the console's) is
 * committed once with the first eight characters of its SHA-256 in the name (the server caches `/fonts/*` as immutable,
 * so a name must change when the bytes do), and the two hosted ones together stay within the budget (the console's Fraunces is outside it: it loads behind sign-in).
 */
export function fontProblems(files) {
  const problems = []
  let total = 0
  for (const base of [...HOSTED_FONTS, ...CONSOLE_FONTS]) {
    const mine = files.filter((f) => new RegExp(`^${base}\\.[0-9a-f]{8}\\.woff2$`).test(f.name))
    if (mine.length !== 1) { problems.push(`public/fonts must hold exactly one ${base}.<hash>.woff2 (found ${mine.length})`); continue }
    const hash = createHash('sha256').update(mine[0].bytes).digest('hex').slice(0, 8)
    if (!mine[0].name.includes(`.${hash}.`)) problems.push(`public/fonts/${mine[0].name}: the name's hash is not the file's (${hash}); the server caches fonts as immutable, so rename it and update ${CONSOLE_FONTS.includes(base) ? 'src/styles/shell-fonts.css' : 'src/index.css'}`)
    if (HOSTED_FONTS.includes(base)) total += mine[0].bytes.length
  }
  // Nothing else: a stray copy (an older hash, an unnamed face) would ship and be cached for a year.
  const known = new RegExp(`^(${[...HOSTED_FONTS, ...CONSOLE_FONTS].join('|')})\\.[0-9a-f]{8}\\.woff2$`)
  for (const f of files) if (!known.test(f.name)) problems.push(`public/fonts/${f.name}: not one of the committed faces (${[...HOSTED_FONTS, ...CONSOLE_FONTS].join(', ')})`)
  if (total > FONT_BUDGET) problems.push(`the hosted fonts are ${total} bytes: the budget is ${FONT_BUDGET} (Manrope's 24,836 plus 60 KB)`)
  return problems
}

const SITE_DECLARATION = /(?<![\w-])--lx-[\w-]+\s*:|@property\s+--lx-/g

/**
 * The website's rule: a site CSS file reads the product's `--lx-*` tokens and never declares one (the table writes
 * them to site/app/lx-tokens.css; names for the site's own layout are `--site-*`). `rel` is a path under `site/` with
 * forward slashes. Returns [{ rule: 'site-declares', index, message }]; the generated `app/lx-tokens.css` is exempt.
 */
export function siteCssViolations(rel, text) {
  if (!rel.endsWith('.css') || rel === 'app/lx-tokens.css') return []
  return [...text.matchAll(SITE_DECLARATION)].map((m) => ({
    rule: 'site-declares',
    index: m.index,
    message: `${m[0].replace(/\s*:$/, '')} is declared in site CSS: --lx-* values come from app/lx-tokens.css (edit the table in gen-tokens.mjs); the site's own layout values are named --site-*`,
  }))
}
