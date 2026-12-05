#!/usr/bin/env node
// Writes .claude/skills/auth-ui/SKILL.md, the agent skill for UI work, from the design system's pages in
// site/content/docs/design/ (docs/designs/design-system.md, entry 25). The pages are the rules; the skill is their
// digest: for each page, in the order design/meta.json lists them, its title, its first sentence and its "## Rules"
// section, with links rewritten to point at the full pages and the MDX escapes turned back into plain Markdown. The
// overview page also contributes its "Where it lives" table. Same pages in, same file out.
//
//   node scripts/gen-agent-skill.mjs           write the skill
//   node scripts/gen-agent-skill.mjs --check   exit 1 when the checked-in skill is not what the pages make
//                                              (web/scripts/check-design.mjs runs this)
import { readFile, readdir, writeFile, mkdir } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const designDir = path.join(root, 'site/content/docs/design')
const target = path.join(root, '.claude/skills/auth-ui/SKILL.md')
const skillDir = path.dirname(target)

const DESCRIPTION = [
  "Lullaby's design system for web/ (the hosted sign-in pages, the account center and the admin console) and the",
  'emails: tokens, type, space and radius, elevation and motion, components, patterns, copy, the branding contract,',
  'accessibility and the checks, digested from site/content/docs/design/. Load before any UI, layout, styling, copy or',
  'screen work in web/ or in the email layout.',
].join(' ')

// Sections taken from a page besides its Rules, by file name.
const EXTRA_SECTIONS = { 'index.mdx': ['Where it lives'] }

const posix = (p) => p.split(path.sep).join('/')

/** The design pages in the order design/meta.json lists them: [{ title, file, text }]. */
async function pageOrder() {
  const meta = JSON.parse(await readFile(path.join(designDir, 'meta.json'), 'utf8'))
  const pages = []
  for (const name of meta.pages) {
    const file = `${name}.mdx`
    const { title, body } = splitFrontmatter(await readFile(path.join(designDir, file), 'utf8'), file)
    pages.push({ title, file, text: body })
  }
  const onDisk = (await readdir(designDir)).filter((f) => f.endsWith('.mdx')).sort()
  const listed = new Set(pages.map((p) => p.file))
  const missing = onDisk.filter((f) => !listed.has(f))
  if (missing.length) throw new Error(`design/meta.json does not list ${missing.join(', ')}`)
  return pages
}

/** The page's title from its frontmatter, and the text after the frontmatter. */
function splitFrontmatter(text, file) {
  const m = text.match(/^---\n([\s\S]*?)\n---\n/)
  if (!m) throw new Error(`site/content/docs/design/${file} has no frontmatter`)
  const title = m[1].match(/^title:\s*(.+)$/m)?.[1]
  if (!title) throw new Error(`site/content/docs/design/${file} has no title`)
  return { title: title.startsWith('"') ? JSON.parse(title) : title.trim(), body: text.slice(m[0].length) }
}

/** An MDX line as plain Markdown: the escapes of `{`, `}` and `<`, and `<br />`, undone. Code is left alone. */
function plain(line) {
  return line
    .split(/(`+[^`]*`+)/)
    .map((part, i) =>
      i % 2 === 1 ? part : part.replaceAll('\\{', '{').replaceAll('\\}', '}').replaceAll('&lt;', '<').replaceAll('<br />', '<br>'),
    )
    .join('')
}

/** The lines of the `## heading` section of `text` (up to the next `## `), trimmed of blank edges; null if absent. */
function section(text, heading) {
  const lines = text.split('\n')
  const start = lines.findIndex((l) => l.trim() === `## ${heading}`)
  if (start < 0) return null
  let end = lines.findIndex((l, i) => i > start && l.startsWith('## '))
  if (end < 0) end = lines.length
  const body = lines.slice(start + 1, end)
  while (body.length && !body[0].trim()) body.shift()
  while (body.length && !body.at(-1).trim()) body.pop()
  return body
}

/** The first sentence of the page's first paragraph. */
function firstSentence(text) {
  const lines = text.split('\n')
  const para = []
  for (const l of lines) {
    if (!l.trim()) {
      if (para.length) break
      continue
    }
    para.push(l.trim())
  }
  const joined = para.join(' ')
  return plain(joined.match(/^.*?[.!?](?=\s|$)/)?.[0] ?? joined)
}

/** `line` with every relative link of the page `file` rewritten to resolve from the skill's folder. */
function relink(line, file) {
  const page = path.join(designDir, file)
  return line.replace(/\]\(([^)\s]+)\)/g, (whole, target) => {
    if (/^[a-z]+:/i.test(target)) return whole
    const [p, anchor] = target.split('#')
    const resolved = p ? path.resolve(path.dirname(page), p) : page
    const rel = posix(path.relative(skillDir, resolved))
    return `](${rel}${anchor ? `#${anchor}` : ''})`
  })
}

/** `text` folded at about 116 characters, each line indented by `indent`. */
function fold(text, indent) {
  const out = []
  let line = ''
  for (const word of text.split(' ')) {
    if (line && line.length + 1 + word.length > 116 - indent.length) {
      out.push(indent + line)
      line = word
    } else {
      line = line ? `${line} ${word}` : word
    }
  }
  if (line) out.push(indent + line)
  return out.join('\n')
}

async function build() {
  const pages = await pageOrder()
  const out = [
    '---',
    'name: auth-ui',
    'description: >-',
    fold(DESCRIPTION, '  '),
    '---',
    '',
    '<!-- Generated by scripts/gen-agent-skill.mjs from site/content/docs/design/. Do not edit by hand: change the',
    '     pages, then run `node scripts/gen-agent-skill.mjs` (npm run check:design fails while this file is stale). -->',
    '',
    '# Auth UI: the design system',
    '',
    "The rules of Lullaby's design system, one section per page of `site/content/docs/design/`. Each section links to",
    'its full page: read it before changing what it covers. Where code and a page disagree, the page wins: fix the',
    'code, or change the page (and regenerate this skill) in the same change.',
  ]
  for (const { title, file, text } of pages) {
    const rules = section(text, 'Rules')
    if (!rules) throw new Error(`site/content/docs/design/${file} has no "## Rules" section`)
    const link = posix(path.relative(skillDir, path.join(designDir, file)))
    out.push('', `## ${title}`, '', `${firstSentence(text)} Full page: [${title}](${link}).`, '')
    out.push(...rules.map((l) => relink(plain(l), file)))
    for (const extra of EXTRA_SECTIONS[file] ?? []) {
      const body = section(text, extra)
      if (!body) throw new Error(`site/content/docs/design/${file} has no "## ${extra}" section`)
      out.push('', `### ${extra}`, '', ...body.map((l) => relink(plain(l), file)))
    }
  }
  return `${out.join('\n')}\n`
}

const skill = await build()
if (process.argv.includes('--check')) {
  const current = await readFile(target, 'utf8').catch(() => '')
  if (current !== skill) {
    console.error('.claude/skills/auth-ui/SKILL.md is stale: run `node scripts/gen-agent-skill.mjs`')
    process.exit(1)
  }
  console.log('.claude/skills/auth-ui/SKILL.md is up to date')
} else {
  await mkdir(skillDir, { recursive: true })
  await writeFile(target, skill)
  console.log(`wrote ${posix(path.relative(root, target))}`)
}
