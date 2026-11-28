import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { pageLabelOf } from './document-title'
import { PAGE_IDS } from './pages'

/** The entries of a committed list in `contracts/` (docs/designs/flows-and-contracts.md, §4.1): name to attributes. */
function list(file: string): Map<string, string> {
  const text = readFileSync(resolve(__dirname, '..', '..', '..', 'contracts', file), 'utf8')
  const entries = new Map<string, string>()
  for (const line of text.split('\n')) {
    if (!line || line.startsWith('#')) continue
    const tab = line.indexOf('\t')
    entries.set(tab < 0 ? line : line.slice(0, tab), tab < 0 ? '' : line.slice(tab + 1))
  }
  return entries
}

describe('hosted pages', () => {
  it('pageLabelOf answers for every path in contracts/hosted-pages.txt, with the words the server writes', () => {
    const pages = list('hosted-pages.txt')
    expect(pages.size).toBeGreaterThan(0)
    for (const [path, attributes] of pages) {
      const match = /^match=(exact|prefix) label=(.+)$/.exec(attributes)
      expect(match, `${path}: ${attributes}`).not.toBeNull()
      const [, how, label] = match!
      expect(pageLabelOf(path), path).toBe(label)
      // A prefix covers everything under it; an exact path covers nothing else under the same root, unless another
      // entry does.
      if (how === 'prefix') expect(pageLabelOf(`${path}/x`), `${path}/x`).toBe(label)
    }
  })

  it('pageLabelOf answers for no path the file does not list', () => {
    const pages = list('hosted-pages.txt')
    const listed = (path: string) =>
      [...pages].some(([p, a]) => p === path || (a.startsWith('match=prefix') && path.startsWith(`${p}/`)))
    for (const path of ['/', '/nope', '/login/x', '/signed-in/x', '/device/x', '/dashboards', '/accounts', '/recovery', '/magical']) {
      expect(pageLabelOf(path) !== null, path).toBe(listed(path))
    }
  })

  it('PAGE_IDS are the page lines of contracts/css.txt', () => {
    const fromFile = [...list('css.txt').keys()].filter((k) => k.startsWith('page:')).map((k) => k.slice('page:'.length))
    expect([...PAGE_IDS].sort()).toEqual(fromFile.sort())
    expect(PAGE_IDS).toHaveLength(10)
  })
})
