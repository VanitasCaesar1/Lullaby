#!/usr/bin/env node
// The flow code's size budget (docs/designs/flows-and-contracts.md, Non-Functional Requirements and Phase 3, item 40):
// the hook and the definitions add at most LIMIT_BYTES gzipped, with no new runtime dependency.
//
//   node scripts/check-flow-size.mjs <dist-dir>
//
// `npm run check:size` builds to a temporary directory and runs it; the CI web job runs it after `npm run build`.
//
// What is measured: `src/flows/` bundled and minified as the production build does it, with everything outside it left
// out (React, the router, `@/lib`, the step components): the code the flows add. The built `flows-*.js` chunk of
// `vite.config.ts` is not that number, because Rolldown also puts into a chunk group the modules it depends on (the
// step components and the UI they share); this script reports the chunk's size next to it, and fails when pages import
// the flows and the build made no such chunk (the chunk rule stopped matching).
//
// The limit is a reviewed edit, never an automatic one: change LIMIT_BYTES in a commit that says why.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { build } from 'vite'

/**
 * The design's figure was 8 KB, "about the size of the step-handling code in today's UniversalLogin once its handlers
 * move into definitions", to be replaced by the real figure from the first Phase 3 build. That build measured 11.9 KB:
 * the eight definitions carry the English of every refusal and notice they raise (the catalogues keep their own copy)
 * and the routes the reference lists, and the hook is 6 KB minified. `exceptions` (text for the reference) is already
 * dropped from the build. The limit was that figure with about 10% room (13 KB).
 *
 * Phase 5 (item 47) added the recovery, consent, device and org-setup flows: 15.6 KB. Each of those flows runs only
 * on its own page, but this check measures all of src/flows together, so the limit moves with them, reviewed in the
 * commit that added them: 17 KB, about 10% room again. Raising it again is a reviewed edit.
 */
const LIMIT_BYTES = 17 * 1024

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const flowsDir = path.join(webRoot, 'src', 'flows')
const dist = process.argv[2]
if (!dist) {
  console.error('usage: node scripts/check-flow-size.mjs <dist-dir>')
  process.exit(2)
}

const kb = (n) => `${(n / 1024).toFixed(2)} KB`

/** The flow code as the production build minifies it, gzipped: [bytes, files]. */
async function measureFlowCode() {
  const entries = Object.fromEntries(
    readdirSync(flowsDir)
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts') && !f.includes('.test.'))
      .map((f) => [f.replace(/\.ts$/, ''), path.join(flowsDir, f)]),
  )
  const result = await build({
    root: webRoot,
    configFile: false,
    logLevel: 'silent',
    build: {
      write: false,
      minify: 'oxc',
      lib: { entry: { useFlow: entries.useFlow, index: entries.index }, formats: ['es'] },
      rolldownOptions: {
        // A relative import is inside `src/flows/`; every other import (a package, `@/…`) is not the flow code.
        external: (id) => !id.startsWith('.') && !path.isAbsolute(id),
      },
    },
  })
  const outputs = (Array.isArray(result) ? result : [result]).flatMap((r) => r.output).filter((o) => o.type === 'chunk')
  const bytes = gzipSync(Buffer.concat(outputs.map((o) => Buffer.from(o.code))), { level: 9 }).length
  return { bytes, files: Object.keys(entries).length }
}

/** The built `flows-<hash>.js` chunks under `dir`. */
function chunks(dir) {
  const found = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const file = path.join(dir, entry.name)
    if (entry.isDirectory()) found.push(...chunks(file))
    else if (/^flows-[\w-]+\.js$/.test(entry.name)) found.push(file)
  }
  return found
}

/** Whether any source file outside `src/flows/` imports the flows. */
function pagesImportFlows(dir = path.join(webRoot, 'src')) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const file = path.join(dir, entry.name)
    if (file === flowsDir) continue
    if (entry.isDirectory()) {
      if (pagesImportFlows(file)) return true
    } else if (/\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) && /from '@\/flows(\/|')/.test(readFileSync(file, 'utf8'))) {
      // Steps import `@/flows/types` for types only; a runtime import is any other.
      if (/^import (?!type )[^\n]*from '@\/flows(\/|')/m.test(readFileSync(file, 'utf8'))) return true
    }
  }
  return false
}

if (!existsSync(dist) || !statSync(dist).isDirectory()) {
  console.error(`check-flow-size: ${dist} is not a directory (build first: npm run check:size)`)
  process.exit(2)
}

const { bytes, files } = await measureFlowCode()
console.log(`flow code: ${kb(bytes)} gzipped over ${files} files (limit ${kb(LIMIT_BYTES)})`)

const built = chunks(dist)
for (const file of built) {
  console.log(`built chunk ${path.basename(file)}: ${kb(gzipSync(readFileSync(file), { level: 9 }).length)} gzipped (the flow code and the modules it depends on)`)
}
if (built.length === 0 && pagesImportFlows()) {
  console.error('check-flow-size: pages import the flows but the build has no flows-*.js chunk. Check codeSplitting in vite.config.ts.')
  process.exit(1)
}
if (bytes > LIMIT_BYTES) {
  console.error(`check-flow-size: the flow code is ${kb(bytes)} gzipped, over the ${kb(LIMIT_BYTES)} limit.`)
  process.exit(1)
}
