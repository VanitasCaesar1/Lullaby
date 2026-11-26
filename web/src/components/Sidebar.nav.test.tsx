import { describe, expect, it } from 'vitest'
import { visibleNavItems } from './Sidebar'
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

const nav = (role: string, c: Capabilities | null = caps) => visibleNavItems(navItemsForTest(), role !== 'user', role, c)

// The real list lives in Sidebar.tsx and is not exported; ask `visibleNavItems` about a copy of its shape.
function navItemsForTest() {
  const icon = (() => null) as never
  return [
    { label: 'Menu', type: 'section' as const, admin: true },
    { href: '/dashboard', icon, label: 'Dashboard', admin: true, cap: 'stats.read' },
    { href: '/dashboard/users', icon, label: 'Users', admin: true, cap: 'users.read' },
    { href: '/dashboard/directory', icon, label: 'Directory', admin: true },
    { label: 'Manage', type: 'section' as const, admin: true },
    { href: '/dashboard/permissions-sync', icon, label: 'Permissions sync', admin: true, cap: 'authz.read' },
    { href: '/dashboard/impersonation-logs', icon, label: 'Impersonation', admin: true },
    { label: 'Account', type: 'section' as const },
    { href: '/account/profile', icon, label: 'My Profile' },
  ]
}

const labels = (items: ReturnType<typeof nav>) => items.map((i) => i.label)

describe('visibleNavItems', () => {
  it('shows an ordinary account only the account pages', () => {
    expect(labels(nav('user'))).toEqual(['Account', 'My Profile'])
  })

  it('shows Read-only the pages its capabilities open, and no empty section heading', () => {
    expect(labels(nav('read_only'))).toEqual(['Menu', 'Dashboard', 'Account', 'My Profile'])
  })

  it('shows Support the person pages but not the Admin-only ones', () => {
    expect(labels(nav('support'))).toEqual(['Menu', 'Dashboard', 'Users', 'Account', 'My Profile'])
  })

  it('shows an Admin every console page, a page with no capability included', () => {
    expect(labels(nav('admin'))).toEqual([
      'Menu', 'Dashboard', 'Users', 'Directory', 'Manage', 'Permissions sync', 'Impersonation', 'Account', 'My Profile',
    ])
  })

  it('shows Permissions sync only to the role the server names for authz.read', () => {
    expect(labels(nav('support'))).not.toContain('Permissions sync')
    expect(labels(nav('read_only', { ...caps, 'authz.read': 'read_only' }))).toContain('Permissions sync')
  })

  it('while the matrix loads shows an Admin everything and Support nothing of the console', () => {
    expect(labels(nav('admin', null))).toEqual(labels(nav('admin')))
    expect(labels(nav('support', null))).toEqual(['Account', 'My Profile'])
  })
})
