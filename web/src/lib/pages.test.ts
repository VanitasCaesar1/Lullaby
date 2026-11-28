import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { pageLabelOf } from './document-title'
import { PAGE_IDS, PAGE_OF } from './pages'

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

/** The page components that run `useFlow` and draw the running flow's step in `FlowFrame` (item 37). */
const FLOW_HOSTS: string[] = [
  'UniversalLogin', 'SsoFinish', 'Invite', 'MagicLink', 'PasswordReset', 'PhonePasswordReset', 'PasswordResetComplete',
  'RecoverAccount', 'RecoverCancel', 'DevicePage', 'ConsentPage', 'OrgSetup',
]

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

  it('every page component passes its id to the frame (the map of item 16)', () => {
    expect(Object.keys(PAGE_OF).length).toBe(15)
    for (const [component, id] of Object.entries(PAGE_OF)) {
      const file = ['pages', 'pages/auth']
        .map((dir) => resolve(__dirname, '..', dir, `${component}.tsx`))
        .find((f) => existsSync(f))
      expect(file, `${component}.tsx`).toBeDefined()
      const source = readFileSync(file!, 'utf8')
      if (FLOW_HOSTS.includes(component)) {
        // A page that runs flows hands its id to `useFlow` (the id of the flows that have none) and draws the frame with
        // the id of the flow that is running (`FlowFrame`): its own, or `mfa` and `sign-up` where it hosts them.
        expect(source, `${component} should run its flow with page: '${id}'`).toContain(`page: '${id}'`)
        expect(source, `${component} should draw the running flow in FlowFrame`).toContain('<FlowFrame handle={handle} />')
        for (const other of PAGE_IDS) if (other !== id) expect(source, `${component} has page: '${other}'`).not.toContain(`page: '${other}'`)
        continue
      }
      expect(source, `${component} should pass page="${id}"`).toContain(`page="${id}"`)
      // And no other id: a page has the one.
      for (const other of PAGE_IDS) if (other !== id) expect(source, `${component} has page="${other}"`).not.toContain(`page="${other}"`)
    }
  })
})
