import { describe, expect, it } from 'vitest'
import { findNavPage, navSections, navTabs, pageTrail, sectionsOfTab, tabOfPath, visibleNavSections, visibleNavTabs, type NavSection } from './nav'
import type { Capabilities } from '@/lib/consoleRoles'

const caps: Capabilities = {
  'stats.read': 'read_only',
  'clients.read': 'read_only',
  'users.read': 'support',
  'organizations.list': 'support',
  'audit.read': 'support',
  'sessions.read': 'support',
  'security_events.read': 'support',
  'webhooks.read': 'read_only',
  'analytics.read': 'read_only',
  'providers.read': 'read_only',
  'secrets.read': 'read_only',
  'signing_keys.read': 'read_only',
  'authz.read': 'admin',
  'developer_scopes.read': 'read_only',
  'access_catalog.read': 'read_only',
  'settings.read': 'read_only',
}

const icon = (() => null) as never
// A small copy of the real list's shape, so the expectations stay readable.
const sections: NavSection[] = [
  {
    label: 'Overview', icon, tab: 'console', admin: true, items: [
      { href: '/dashboard', label: 'Dashboard', cap: 'stats.read' },
    ],
  },
  {
    label: 'People', icon, tab: 'console', admin: true, items: [
      { href: '/dashboard/users', label: 'Users', cap: 'users.read' },
      { href: '/dashboard/directory', label: 'Directory' },
    ],
  },
  {
    label: 'Security', icon, tab: 'security', admin: true, items: [
      { href: '/dashboard/permissions-sync', label: 'Permissions sync', cap: 'authz.read' },
      { href: '/dashboard/impersonation-logs', label: 'Impersonation' },
    ],
  },
  { label: 'Your account', icon, tab: 'you', items: [{ href: '/account/profile', label: 'My profile' }] },
]

const nav = (role: string, c: Capabilities | null = caps) => visibleNavSections(sections, role !== 'user', role, c)
const shape = (shown: NavSection[]) => shown.map((s) => `${s.label}: ${s.items.map((i) => i.label).join(', ')}`)

describe('visibleNavSections', () => {
  it('shows an ordinary account only the account pages', () => {
    expect(shape(nav('user'))).toEqual(['Your account: My profile'])
  })

  it('shows Read-only the pages its capabilities open, and no empty section', () => {
    expect(shape(nav('read_only'))).toEqual(['Overview: Dashboard', 'Your account: My profile'])
  })

  it('shows Support the person pages but not the Admin-only ones', () => {
    expect(shape(nav('support'))).toEqual(['Overview: Dashboard', 'People: Users', 'Your account: My profile'])
  })

  it('shows an Admin every console page, a page with no capability included', () => {
    expect(shape(nav('admin'))).toEqual([
      'Overview: Dashboard',
      'People: Users, Directory',
      'Security: Permissions sync, Impersonation',
      'Your account: My profile',
    ])
  })

  it('shows Permissions sync only to the role the server names for authz.read', () => {
    expect(shape(nav('support')).join()).not.toContain('Permissions sync')
    expect(shape(nav('read_only', { ...caps, 'authz.read': 'read_only' }))).toContain('Security: Permissions sync')
  })

  it('while the matrix loads shows an Admin everything and Support nothing of the console', () => {
    expect(shape(nav('admin', null))).toEqual(shape(nav('admin')))
    expect(shape(nav('support', null))).toEqual(['Your account: My profile'])
  })
})

describe('findNavPage', () => {
  const at = (path: string) => findNavPage(navSections, path)?.item.label

  it('finds a page and the page a detail path sits under', () => {
    expect(at('/dashboard')).toBe('Dashboard')
    expect(at('/dashboard/users/42')).toBe('Users')
    expect(at('/account/security')).toBe('Security')
  })

  it('matches a prefix only at a segment boundary', () => {
    expect(at('/dashboard/security-events')).toBe('Security events')
    expect(at('/dashboard/security')).toBe('Security')
  })

  it('does not take every console path for the dashboard', () => {
    expect(at('/dashboard/sessions')).toBeUndefined()
  })

  it('lists every console and account page once', () => {
    const hrefs = navSections.flatMap((s) => s.items.map((i) => i.href))
    expect(new Set(hrefs).size).toBe(hrefs.length)
    expect(hrefs).toHaveLength(39)
  })
})

describe('pageTrail', () => {
  it('names the section and the page', () => {
    expect(pageTrail('/dashboard/users', 'Admin console', 'Users')).toEqual([{ label: 'People' }, { label: 'Users' }])
  })

  it('links a detail page back to its list', () => {
    expect(pageTrail('/dashboard/users/42', 'Admin console', 'User')).toEqual([
      { label: 'People' },
      { label: 'Users', href: '/dashboard/users' },
      { label: 'User' },
    ])
  })

  it('does not repeat a section named like its page', () => {
    expect(pageTrail('/dashboard/security', 'Admin console', 'Security')).toEqual([{ label: 'Security' }])
  })

  it('falls back to the area for a page in no section', () => {
    expect(pageTrail('/dashboard/sessions', 'Admin console', 'Sessions')).toEqual([{ label: 'Admin console' }, { label: 'Sessions' }])
  })
})

describe('the sidebar tabs', () => {
  const ids = (shown: NavSection[]) => visibleNavTabs(shown).map((t) => t.id)

  it('lists Console, Security and You, in that order', () => {
    expect(navTabs.map((t) => [t.id, t.label])).toEqual([['console', 'Console'], ['security', 'Security'], ['you', 'You']])
  })

  it('puts every section in one tab: the console areas, security and activity, and the account pages', () => {
    const tabOf = (label: string) => navSections.find((s) => s.label === label)?.tab
    expect(['Overview', 'People', 'Apps', 'Deployment'].map(tabOf)).toEqual(['console', 'console', 'console', 'console'])
    expect(['Security', 'Activity'].map(tabOf)).toEqual(['security', 'security'])
    expect(tabOf('Your account')).toBe('you')
    expect(navSections.every((s) => navTabs.some((t) => t.id === s.tab))).toBe(true)
  })

  it('shows a person who is not a console member only You', () => {
    expect(ids(nav('user'))).toEqual(['you'])
  })

  it('shows a tab only when it has a visible section', () => {
    // Read-only sees Overview, which is in Console; every Security section needs a capability it lacks here.
    expect(ids(nav('read_only', { 'stats.read': 'read_only' }))).toEqual(['console', 'you'])
    expect(ids(nav('support'))).toEqual(['console', 'you'])
  })

  it('shows an Admin all three', () => {
    expect(ids(nav('admin'))).toEqual(['console', 'security', 'you'])
    expect(ids(visibleNavSections(navSections, true, 'admin', null))).toEqual(['console', 'security', 'you'])
  })

  it('gives each tab the sections of its own', () => {
    const shown = nav('admin')
    expect(shape(sectionsOfTab(shown, 'console'))).toEqual(['Overview: Dashboard', 'People: Users, Directory'])
    expect(shape(sectionsOfTab(shown, 'security'))).toEqual(['Security: Permissions sync, Impersonation'])
    expect(shape(sectionsOfTab(shown, 'you'))).toEqual(['Your account: My profile'])
  })

  it('finds the tab a path belongs to, detail pages included', () => {
    const at = (path: string) => tabOfPath(navSections, path)
    expect(at('/dashboard/users/42')).toBe('console')
    expect(at('/dashboard/applications')).toBe('console')
    expect(at('/dashboard/settings')).toBe('console')
    expect(at('/dashboard/security')).toBe('security')
    expect(at('/dashboard/security-events')).toBe('security')
    expect(at('/dashboard/audit')).toBe('security')
    expect(at('/account/security')).toBe('you')
    expect(at('/account/login-history')).toBe('you')
    expect(at('/dashboard/sessions')).toBeNull()
  })

  it('keeps all 39 pages reachable across the tabs', () => {
    const all = navTabs.flatMap((t) => sectionsOfTab(navSections, t.id)).flatMap((s) => s.items)
    expect(all).toHaveLength(39)
  })
})
