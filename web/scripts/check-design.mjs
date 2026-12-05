#!/usr/bin/env node
// The design system's check (docs/designs/design-system.md, section 9). `npm run check:design` runs it, and so does
// the image build. It fails on what drifts from the tokens and names what to use instead:
//
//   type      a raw `text-[13px]`                        → the type step (text-caption … text-display)
//   radius    a raw `rounded-[24px]`                     → rounded-1 … rounded-6, rounded-full, rounded-mark
//   shadow    a raw `shadow-[…]`                         → shadow-raised, shadow-popover, shadow-dialog, shadow-inset
//   hex       a hex colour outside tokens.css             → a --lx-* token
//   palette   a Tailwind palette class, text-white, bg-black → a --lx-* token (text-[var(--lx-on-solid)], bg-overlay)
//   old-token one of today's names (var(--primary-fill)) → its --lx-* name (they stay only as aliases for operators)
//   var       a var(--x) that no token file defines      → a defined token
//   style     an inline style= outside the allowlist     → a token or a class
//   tokens    tokens.css is not what gen-tokens.mjs makes → run node scripts/gen-tokens.mjs
//   copy      words on a hosted page that skip the catalogues → tr('key', 'English') or brandText(brand, 'key', 'English')
//             with the key in src/i18n/en.ts and hi.ts (section 8)
//   skill     .claude/skills/auth-ui/SKILL.md is not what site/content/docs/design/ makes → run node scripts/gen-agent-skill.mjs
//             (from the repository root; skipped where ../scripts/ is absent, as in the image build's context)
//
// The night design system's rules are in check-design-rules.mjs (docs/designs/night-design-system.md, "The checks"):
//   face        Fraunces (`font-display`, `font-serif`) only in the five parts that draw the title steps, never next to a
//               bold weight; no raw `font-[…]` or `font-family` in a component
//   lit         `--lx-lit` (gold) only in Sidebar.tsx, HalftoneMoon.tsx and SkyPanel.tsx
//   primary     `--lx-primary`, `-hover` and `--lx-on-primary` only in shadcn/button.tsx and signin-frame.css
//   radius-name Tailwind's `rounded-xl`, `-2xl` and `-3xl` (today's uses are in the baseline until the screens' phases)
//   site-token  `--lx-site-*` only in SkyPanel.tsx and soft-kit.tsx
//   import      HalftoneMoon, SkyPanel and shell-fonts.css imported only where they belong
//   font        public/fonts: the two hosted files carry their content hash and stay within the byte budget
//   site-declares  a CSS file under ../site declares an `--lx-*` variable (skipped where ../site is absent)
//   tokens      also covers the website's copy, ../site/app/lx-tokens.css (skipped where ../site/app is absent)
//
// check-design.baseline.json lists the violations that existed when a rule was added, by file and rule; the check
// fails only when a file has more than its baseline. Clear a file's entry when you fix it (`--write-baseline` rewrites
// the file from what is there now; use it only to remove entries, never to accept new ones). A single value that must
// stay can carry `design-allow: <rule> (<why>)` on its line.
import { readFile, readdir, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { aliases, definedNames, radii, type as typeScale } from './gen-tokens.mjs'
import { fontProblems, nightViolations, siteCssViolations } from './check-design-rules.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const srcRoot = path.join(webRoot, 'src')
const baselinePath = path.join(webRoot, 'scripts/check-design.baseline.json')

// Where a rule does not apply, and why.
const ALLOW = {
  hex: [
    'components/Logo.tsx', // the app mark is drawn in its fixed icon colours
  ],
  shadow: [
    'components/panelui/', // vendored meters: a glow in the meter's own data colour (--pu-color)
  ],
  style: [
    'components/panelui/', // meters and rolling numbers position by value
    'components/dashboard/charts.tsx', // chart geometry
    'components/auth/SignInFrame.tsx', // frameVars: the brand's variables on the frame
    'components/dashboard/BrandPreview.tsx', // the preview's frame variables
    'components/shadcn/toggle-group.tsx', // vendored: its gap variable
    'components/soft/ToastHost.tsx', // sonner reads its colours from variables
  ],
}

// Variables other code defines: Base UI's positioning, Tailwind's internals, sonner's, the frame's brand inputs.
const EXTERNAL_VARS = [/^--anchor-/, /^--available-/, /^--transform-origin$/, /^--positioner-/, /^--popup-/, /^--active-tab-/,
  /^--collapsible-/, /^--accordion-/, /^--scroll-area-/, /^--tw-/, /^--spacing$/, /^--b-/, /^--brand-/, /^--pu-/, /^--gap$/]

// ── copy: the hosted pages draw every visible word from the catalogues (section 8) ──────────────────────────────
// The hosted pages, and what is drawn inside the sign-in frame. The console and the account center stay English.
const HOSTED = [
  'App.tsx', // the hosted pages' loading card
  'components/StatusCard.tsx',
  'components/auth/SignInFrame.tsx',
  'components/CaptchaWidget.tsx',
  'pages/UniversalLogin.tsx',
  'pages/ConsentPage.tsx',
  'pages/DevicePage.tsx',
  'pages/SignedOut.tsx',
  'pages/AppHandoff.tsx',
  'pages/MagicLink.tsx',
  'pages/Invite.tsx',
  'pages/OrgSetup.tsx',
  'pages/auth/',
  'pages/account/EmailChangeConfirm.tsx', // a link page drawn in the frame (StatusCard)
]
// Props and fields whose text a person sees or hears.
const VISIBLE = new Set(['title', 'subtitle', 'label', 'placeholder', 'aria-label', 'alt', 'error', 'children', 'busy', 'message', 'help', 'hint'])
// Calls whose arguments are already the catalogue's.
const CATALOGUE_CALLS = new Set(['tr', 't', 'brandText'])
// Words that stay as they are in every language: names and protocols.
const NAMES = /^(Lullaby|SAML|OpenID Connect|OIDC|SCIM|SSO|OTP|DNS|PEM|Entra|Okta|Google|Microsoft|Apple|GitHub|Passkey)$/
// Samples, not words: an address, a domain, a code mask.
const SAMPLE = /^(https?:\/\/\S*|[\w.-]+\.[a-z]{2,}|[\w.+-]+@[\w.-]+|X{4}-X{4})$/
// Class lists (a tone map's `error: 'bg-[…] text-[…]'`): every token has a dash, a bracket or a colon.
const CLASSES = /^(?:\S*[-[\]:]\S*)(?: \S*[-[\]:]\S*)*$/

const isHosted = (rel) => HOSTED.some((h) => rel === h || (h.endsWith('/') && rel.startsWith(h)))
const isWords = (s) => {
  const v = s.replace(/\s+/g, ' ').trim()
  return /\p{L}/u.test(v) && !NAMES.test(v) && !SAMPLE.test(v) && !CLASSES.test(v)
}

/** Words in `text` (a hosted .tsx file) that do not come from the catalogues: [{ index, text }]. */
function untranslated(text, fileName) {
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const out = []
  const flag = (node, words) => out.push({ index: node.getStart(sf) + (node.kind === ts.SyntaxKind.JsxText ? node.getText(sf).search(/\S/) : 0), text: words })
  // A string in value position: the expression itself, a branch of `?:`, an operand of `||`/`??`/`&&`, a template's
  // text. Call arguments (tr(…), and any other call), comparisons and function bodies are not values shown.
  const values = (e) => {
    if (!e) return
    if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e)) return values(e.expression)
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) { if (isWords(e.text)) flag(e, e.text); return }
    if (ts.isTemplateExpression(e)) {
      const parts = [e.head.text, ...e.templateSpans.map((s) => s.literal.text)].join(' ')
      if (isWords(parts)) flag(e, parts)
      return
    }
    if (ts.isConditionalExpression(e)) { values(e.whenTrue); values(e.whenFalse); return }
    if (ts.isBinaryExpression(e) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.AmpersandAmpersandToken].includes(e.operatorToken.kind)) {
      if (e.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken) values(e.left)
      values(e.right)
      return
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) { values(e.left); values(e.right) }
  }
  const nameOf = (n) => (n && (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isJsxNamespacedName?.(n)) ? n.getText(sf).replace(/^['"]|['"]$/g, '') : '')
  const visit = (node) => {
    if (ts.isCallExpression(node)) {
      const callee = ts.isIdentifier(node.expression) ? node.expression.text : ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : ''
      if (CATALOGUE_CALLS.has(callee)) return
      // setError('…'), setNote('…'), setMessage('…'): a message shown next.
      if (/^set\w*(Error|Note|Message|Notice)$/.test(callee)) node.arguments.forEach(values)
    }
    if (ts.isJsxText(node)) {
      if (isWords(node.text)) flag(node, node.text.trim())
    } else if (ts.isJsxAttribute(node) && VISIBLE.has(nameOf(node.name)) && node.initializer) {
      if (ts.isStringLiteral(node.initializer)) { if (isWords(node.initializer.text)) flag(node.initializer, node.initializer.text) }
      else if (ts.isJsxExpression(node.initializer)) values(node.initializer.expression)
    } else if (ts.isJsxExpression(node) && node.parent && (ts.isJsxElement(node.parent) || ts.isJsxFragment(node.parent))) {
      values(node.expression)
    } else if (ts.isPropertyAssignment(node) && VISIBLE.has(nameOf(node.name))) {
      values(node.initializer)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const typeBySize = Object.fromEntries(Object.entries(typeScale).map(([k, [size]]) => [String(size), `text-${k}`]))
const oldNames = new Set(Object.keys(aliases).map((k) => k.slice(2)))

async function walk(dir) {
  const out = []
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) out.push(...await walk(p))
    else out.push(p)
  }
  return out
}

const allowed = (rule, rel) => (ALLOW[rule] ?? []).some((a) => rel === a || (a.endsWith('/') && rel.startsWith(a)))

function lineOf(text, index) { return text.slice(0, index).split('\n').length }

async function main() {
  const files = (await walk(srcRoot)).filter((f) => /\.(tsx?|css)$/.test(f) && !/\.test\.tsx?$/.test(f))
  const defined = definedNames()
  const sources = new Map()
  for (const f of files) sources.set(f, await readFile(f, 'utf8'))
  // Every custom property declared in CSS (`--x:`) or set from TypeScript ('--x': …) counts as defined.
  for (const [f, text] of sources) {
    const re = f.endsWith('.css') ? /(--[a-z0-9-]+)\s*:/gi : /['"](--[a-z0-9-]+)['"]\s*[:,]/gi
    for (const m of text.matchAll(re)) defined.add(m[1].slice(2))
  }
  // Tailwind's own theme variables (--color-*, --text-*, --radius-*, --font-*, --shadow-*, --ease-*).
  const themeVar = /^(color|text|radius|font|shadow|ease|spacing|size-element)-/

  const found = [] // { rel, rule, line, message }
  for (const [f, text] of sources) {
    const rel = path.relative(srcRoot, f)
    const isCss = f.endsWith('.css')
    const isTokens = rel === 'styles/tokens.css'
    const lines = text.split('\n')
    // A line may carry `design-allow: <rule> (<why>)` for a value that must stay as it is.
    const add = (rule, index, message) => {
      const line = lineOf(text, index)
      if (allowed(rule, rel) || lines[line - 1]?.includes(`design-allow: ${rule}`)) return
      found.push({ rel, rule, line, message })
    }
    if (!isCss) {
      for (const m of text.matchAll(/\btext-\[(\d+(?:\.\d+)?)(px|rem)\]/g)) {
        add('type', m.index, `${m[0]}: use ${typeBySize[m[1]] ?? 'a type step (text-caption … text-display)'}`)
      }
      for (const m of text.matchAll(/\brounded(?:-[trbl]{1,2})?-\[(?!inherit\])[^\]]+\]/g)) {
        add('radius', m.index, `${m[0]}: use rounded-1 … rounded-6 (${radii.join(' ')} px at the default), rounded-full or rounded-mark`)
      }
      for (const m of text.matchAll(/\bshadow-\[[^\]\s]+\]/g)) {
        add('shadow', m.index, `${m[0]}: use shadow-raised, shadow-popover, shadow-dialog, shadow-inset or shadow-action`)
      }
      for (const m of text.matchAll(/\b(?:bg|text|border|ring|fill|stroke|from|to|via|outline|divide)-(?:red|green|blue|amber|yellow|gray|slate|zinc|neutral|stone|orange|emerald|teal|cyan|sky|indigo|violet|purple|pink|rose|lime|fuchsia)-\d{2,3}\b/g)) {
        add('palette', m.index, `${m[0]}: use a --lx-* token (status: --lx-danger-fg, --lx-success-soft …)`)
      }
      for (const m of text.matchAll(/(?<![\w-])(?:text-white|bg-black|bg-white|text-black)\b/g)) {
        add('palette', m.index, `${m[0]}: use text-[var(--lx-on-solid)], bg-overlay or bg-[var(--lx-surface)]`)
      }
      for (const m of text.matchAll(/\bstyle=\{/g)) add('style', m.index, 'inline style: use a token or a class (or add the file to the allowlist with a reason)')
      if (f.endsWith('.tsx') && isHosted(rel)) {
        for (const w of untranslated(text, f)) {
          add('copy', w.index, `"${w.text.length > 60 ? `${w.text.slice(0, 57)}…` : w.text}": a hosted page's words come from the catalogues, tr('key', 'English') with the key in src/i18n/en.ts and hi.ts`)
        }
      }
    }
    for (const v of nightViolations(rel.split(path.sep).join('/'), text)) add(v.rule, v.index, v.message)
    if (!isTokens) {
      for (const m of text.matchAll(/(?<![\w&-])#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b/g)) {
        add('hex', m.index, `${m[0]}: use a --lx-* token`)
      }
    }
    for (const m of text.matchAll(/var\(--([a-zA-Z0-9-]+)/g)) {
      const name = m[1]
      if (!isTokens && oldNames.has(name)) {
        add('old-token', m.index, `var(--${name}): use var(${aliases[`--${name}`].slice(4, -1)})`)
        continue
      }
      if (defined.has(name) || themeVar.test(name) || EXTERNAL_VARS.some((re) => re.test(`--${name}`))) continue
      add('var', m.index, `var(--${name}) is not defined by any token file`)
    }
  }

  // The website reads the table and never declares an --lx-* value (skipped where ../site is absent: the image build).
  const siteRoot = path.resolve(webRoot, '../site')
  if (existsSync(siteRoot)) {
    const cssFiles = []
    const walk = async (dir) => {
      for (const e of await readdir(dir, { withFileTypes: true })) {
        if (e.isDirectory()) await walk(path.join(dir, e.name))
        else if (e.name.endsWith('.css')) cssFiles.push(path.join(dir, e.name))
      }
    }
    for (const d of ['app', 'components']) if (existsSync(path.join(siteRoot, d))) await walk(path.join(siteRoot, d))
    for (const f of cssFiles) {
      const text = await readFile(f, 'utf8')
      const rel = path.relative(siteRoot, f).split(path.sep).join('/')
      for (const v of siteCssViolations(rel, text)) {
        found.push({ rel: path.relative(srcRoot, f), rule: v.rule, line: text.slice(0, v.index).split('\n').length, message: v.message })
      }
    }
  }

  // The class merger (src/lib/tw.ts) knows every utility the token table makes.
  const tw = sources.get(path.join(srcRoot, 'lib/tw.ts')) ?? ''
  const listed = (name) => [...(tw.match(new RegExp(`${name} = \\[([^\\]]*)\\]`))?.[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]).join(',')
  if (listed('TYPE_STEPS') !== Object.keys(typeScale).join(',')) {
    found.push({ rel: 'lib/tw.ts', rule: 'tokens', line: 1, message: `TYPE_STEPS must list ${Object.keys(typeScale).join(', ')}` })
  }
  if (listed('RADIUS_STEPS') !== [...radii.map((_, i) => String(i + 1)), 'mark', 'control'].join(',')) {
    found.push({ rel: 'lib/tw.ts', rule: 'tokens', line: 1, message: 'RADIUS_STEPS must list the radius steps, mark and control' })
  }

  // The token files (the product's, and the website's where ../site/app exists) are what the table makes.
  try {
    execFileSync(process.execPath, [path.join(webRoot, 'scripts/gen-tokens.mjs'), '--check'], { stdio: 'pipe' })
  } catch (err) {
    found.push({ rel: 'styles/tokens.css', rule: 'tokens', line: 1, message: `stale: run \`node scripts/gen-tokens.mjs\` (${String(err.stderr ?? '').trim().replace(/\n/g, '; ')})` })
  }

  // The hosted fonts: content-hashed names, and the byte budget.
  const fontDir = path.join(webRoot, 'public/fonts')
  const fontFiles = existsSync(fontDir)
    ? await Promise.all((await readdir(fontDir)).filter((n) => n.endsWith('.woff2')).map(async (name) => ({ name, bytes: await readFile(path.join(fontDir, name)) })))
    : []
  for (const message of fontProblems(fontFiles)) found.push({ rel: '../public/fonts', rule: 'font', line: 1, message })

  // The agent skill is what the design docs make (site/content/docs/design/, written by the repository's scripts/gen-agent-skill.mjs).
  // The image build's context leaves out the repository's scripts/, so the check runs only where the script is.
  const skillScript = path.join(webRoot, '../scripts/gen-agent-skill.mjs')
  if (existsSync(skillScript)) {
    try {
      execFileSync(process.execPath, [skillScript, '--check'], { stdio: 'pipe' })
    } catch {
      found.push({ rel: path.relative(srcRoot, path.join(webRoot, '../.claude/skills/auth-ui/SKILL.md')), rule: 'skill', line: 1, message: 'stale: run node scripts/gen-agent-skill.mjs' })
    }
  }

  const counts = {}
  for (const v of found) {
    counts[v.rel] ??= {}
    counts[v.rel][v.rule] = (counts[v.rel][v.rule] ?? 0) + 1
  }
  if (process.argv.includes('--write-baseline')) {
    const sorted = Object.fromEntries(Object.keys(counts).sort().map((k) => [k, counts[k]]))
    await writeFile(baselinePath, `${JSON.stringify(sorted, null, 2)}\n`)
    console.log(`wrote ${path.relative(webRoot, baselinePath)} (${found.length} known violations)`)
    return
  }
  const baseline = JSON.parse(await readFile(baselinePath, 'utf8').catch(() => '{}'))
  const failures = []
  const shrunk = []
  for (const [rel, rules] of Object.entries(counts)) {
    for (const [rule, n] of Object.entries(rules)) {
      const known = baseline[rel]?.[rule] ?? 0
      if (n > known) failures.push(...found.filter((v) => v.rel === rel && v.rule === rule).map((v) => `  src/${v.rel}:${v.line}  [${v.rule}] ${v.message}`))
      else if (n < known) shrunk.push(`${rel} ${rule} ${known} → ${n}`)
    }
  }
  for (const [rel, rules] of Object.entries(baseline)) {
    for (const [rule, known] of Object.entries(rules)) if (!counts[rel]?.[rule] && known) shrunk.push(`${rel} ${rule} ${known} → 0`)
  }
  const total = Object.values(baseline).reduce((a, r) => a + Object.values(r).reduce((x, y) => x + y, 0), 0)
  if (shrunk.length) console.log(`Fixed since the baseline (remove them from scripts/check-design.baseline.json):\n${shrunk.map((s) => `  ${s}`).join('\n')}`)
  if (failures.length) {
    console.error(`check:design found ${failures.length} new violation(s):\n${failures.join('\n')}`)
    process.exit(1)
  }
  if (shrunk.length) {
    console.error('check:design: the baseline lists violations that are gone; lower it (node scripts/check-design.mjs --write-baseline)')
    process.exit(1)
  }
  console.log(`check:design: no new violations (${total} known in the baseline)`)
}

await main()
