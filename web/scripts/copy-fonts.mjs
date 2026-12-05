#!/usr/bin/env node
// Copies the hosted pages' Instrument Sans file from @fontsource-variable/instrument-sans (5.3.0) into public/fonts/ as
// `instrument-sans-latin.<hash>.woff2`, the first eight characters of its SHA-256 in the name. The server serves
// `/fonts/*` as immutable (crates/api/src/routes.rs), so a name must change when the bytes do; `npm run check:design`
// fails when a committed name and its content disagree. The Fraunces cut has its own script (cut-fraunces.py).
//
//   node scripts/copy-fonts.mjs     write public/fonts/instrument-sans-latin.<hash>.woff2 (and remove older copies)
//
// The `@font-face` in src/index.css names the file: edit the name there after a new copy.
import { createHash } from 'node:crypto'
import { readFile, readdir, unlink, writeFile, mkdir } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const source = path.join(root, 'node_modules/@fontsource-variable/instrument-sans/files/instrument-sans-latin-wght-normal.woff2')
const outDir = path.join(root, 'public/fonts')

const bytes = await readFile(source)
const hash = createHash('sha256').update(bytes).digest('hex').slice(0, 8)
await mkdir(outDir, { recursive: true })
for (const file of await readdir(outDir)) {
  if (/^instrument-sans-latin\.[0-9a-f]{8}\.woff2$/.test(file)) await unlink(path.join(outDir, file))
}
const name = `instrument-sans-latin.${hash}.woff2`
await writeFile(path.join(outDir, name), bytes)
console.log(`wrote public/fonts/${name} (${bytes.length} bytes)`)
