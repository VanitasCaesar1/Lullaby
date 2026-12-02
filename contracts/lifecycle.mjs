// The contract check for the lists the web and auth-client own (docs/designs/flows-and-contracts.md §4.2 and §4.3), the
// same rules and messages as crates/api/src/contracts_tests.rs, which owns the Rust-side lists. Used by
// web/scripts/export-contracts.mjs and packages/auth-client/scripts/check-dist.mjs; reads deprecations.toml, so it
// travels with contracts/ (the Docker web stage copies this directory).
//
//   checkSurface({ surface, header, code })   compare the code's entries with contracts/<surface>.txt, or write it
//                                             with UPDATE_CONTRACTS=1
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const dir = path.dirname(fileURLToPath(import.meta.url))
const MIN_DEPRECATION_DAYS = 90

/** A version `major.minor.patch` as numbers, or null. */
function version(text) {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(text))
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null
}

function before(a, b) {
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] < b[i]
  return false
}

/** The workspace version: web/package.json carries it (a Rust test keeps it equal to the workspace's). */
export function workspaceVersion() {
  const text = readFileSync(path.join(dir, '../web/package.json'), 'utf8')
  const v = JSON.parse(text).version
  if (!version(v)) throw new Error(`web/package.json version ${v} is not major.minor.patch`)
  return v
}

/**
 * The entries of deprecations.toml: `[[deprecation]]` tables of `key = "value"` lines (all this file uses). Anything
 * else is an error, so the file stays in the subset this reads and Rust's `toml` crate reads the same.
 */
export function parseDeprecations(text) {
  const entries = []
  for (const [i, raw] of text.split('\n').entries()) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    if (line === '[[deprecation]]') {
      entries.push({})
      continue
    }
    const kv = /^([a-z_]+)\s*=\s*"((?:[^"\\]|\\.)*)"\s*(?:#.*)?$/.exec(line)
    if (!kv || entries.length === 0) throw new Error(`contracts/deprecations.toml line ${i + 1}: expected [[deprecation]] or key = "value"`)
    entries[entries.length - 1][kv[1]] = kv[2]
  }
  const fields = ['surface', 'name', 'replacement', 'deprecated_in', 'deprecated_on', 'removed_in', 'reason']
  for (const e of entries) {
    for (const f of fields) if (typeof e[f] !== 'string') throw new Error(`contracts/deprecations.toml: an entry has no ${f}`)
  }
  return entries
}

/** Whether what `d` deprecated may be removed now: the version reached `removed_in`, and from 1.0, 90 days passed. */
export function removalAllowed(d, current, today) {
  const removedIn = version(d.removed_in)
  const now = version(current)
  if (!removedIn || before(now, removedIn)) {
    return `${d.surface} "${d.name}" may only be removed in ${d.removed_in} (the workspace is at ${current})`
  }
  if (now[0] >= 1) {
    const on = new Date(`${d.deprecated_on}T00:00:00Z`)
    const free = new Date(on.getTime() + MIN_DEPRECATION_DAYS * 86_400_000)
    if (Number.isNaN(on.getTime()) || today < free) {
      return `${d.surface} "${d.name}" was deprecated on ${d.deprecated_on} and may not be removed for ${MIN_DEPRECATION_DAYS} days (before ${free.toISOString().slice(0, 10)})`
    }
  }
  return null
}

/** `name<TAB>attributes` lines, sorted, no name twice, `#` comments: a Map, or throws with every problem. */
export function parseList(text) {
  const entries = new Map()
  const problems = []
  let previous = null
  for (const [i, line] of text.split('\n').entries()) {
    if (!line || line.startsWith('#')) continue
    const tab = line.indexOf('\t')
    const name = tab < 0 ? line : line.slice(0, tab)
    const attributes = tab < 0 ? '' : line.slice(tab + 1)
    if (!name || name !== name.trim() || attributes !== attributes.trim()) {
      problems.push(`line ${i + 1}: stray whitespace or an empty name`)
      continue
    }
    if (previous !== null && name <= previous) problems.push(`line ${i + 1}: "${name}" is not after "${previous}" (sorted, no name twice)`)
    previous = name
    entries.set(name, attributes)
  }
  if (problems.length) throw new Error(problems.join('\n  '))
  return entries
}

export function renderList(header, entries) {
  const sorted = [...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const lines = header.split('\n').map((l) => `# ${l}`)
  lines.push('# One entry per line: name<TAB>attributes, sorted. Written by `UPDATE_CONTRACTS=1`; see README.md.')
  for (const [name, attributes] of sorted) lines.push(attributes ? `${name}\t${attributes}` : name)
  return `${lines.join('\n')}\n`
}

/** What differs: [{ kind: 'update' | 'removal-allowed' | 'refused', message }]. */
export function compare({ surface, committed, code, deprecations, version: current, today }) {
  let file
  try {
    file = parseList(committed)
  } catch (e) {
    return [{ kind: 'refused', message: `contracts/${surface}.txt: ${e.message}` }]
  }
  const findings = []
  for (const [name, attributes] of code) {
    if (!file.has(name)) {
      findings.push({ kind: 'update', message: `"${name}" is in the code but not in contracts/${surface}.txt: add it (\`UPDATE_CONTRACTS=1\`)` })
    } else if (file.get(name) !== attributes) {
      findings.push({
        kind: 'update',
        message: `"${name}" is "${attributes}" in the code but "${file.get(name)}" in contracts/${surface}.txt: update it (\`UPDATE_CONTRACTS=1\`)`,
      })
    }
  }
  for (const name of file.keys()) {
    if (code.has(name)) continue
    const entry = deprecations.find((d) => d.surface === surface && d.name === name)
    if (!entry) {
      findings.push({
        kind: 'refused',
        message: `"${name}" is in contracts/${surface}.txt but gone from the code: a public name is removed only after a deprecations.toml entry (surface "${surface}", name "${name}")`,
      })
      continue
    }
    const why = removalAllowed(entry, current, today)
    findings.push(
      why
        ? { kind: 'refused', message: `${why}: restore "${name}" in the code` }
        : { kind: 'removal-allowed', message: `"${name}" is gone from the code and its removal is allowed: drop it from contracts/${surface}.txt (\`UPDATE_CONTRACTS=1\`)` },
    )
  }
  return findings
}

/** `code`: a Map of name to attributes. Throws when the file and the code disagree; writes the file with UPDATE_CONTRACTS=1. */
export function checkSurface({ surface, header, code }) {
  const file = path.join(dir, `${surface}.txt`)
  const deprecations = parseDeprecations(readFileSync(path.join(dir, 'deprecations.toml'), 'utf8'))
  const args = { surface, code, deprecations, version: workspaceVersion(), today: new Date() }
  if (process.env.UPDATE_CONTRACTS) {
    const refused = compare({ ...args, committed: existsSync(file) ? readFileSync(file, 'utf8') : '' }).filter((f) => f.kind === 'refused')
    if (refused.length) throw new Error(`contracts/${surface}.txt cannot be updated:\n  ${refused.map((f) => f.message).join('\n  ')}`)
    mkdirSync(dir, { recursive: true })
    writeFileSync(file, renderList(header, code))
    return 'written'
  }
  if (!existsSync(file)) throw new Error(`contracts/${surface}.txt does not exist (\`UPDATE_CONTRACTS=1\` writes it)`)
  const findings = compare({ ...args, committed: readFileSync(file, 'utf8') })
  if (findings.length) throw new Error(`contracts/${surface}.txt and the code disagree:\n  ${findings.map((f) => f.message).join('\n  ')}`)
  return 'ok'
}
