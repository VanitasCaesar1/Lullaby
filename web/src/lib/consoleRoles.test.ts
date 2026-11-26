import { describe, expect, it } from 'vitest'
import {
  can, canSeeNavItem, CONSOLE_TEAM_ROLES, consoleRank, consoleRoleLabel, isConsoleMember, isOwnerRole, ROLE_CHOICES,
  type Capabilities,
} from './consoleRoles'

/** What `GET /admin/console-roles` sends for a few capabilities (minimums come from the server's route table). */
const caps: Capabilities = {
  'stats.read': 'read_only',
  'users.read': 'support',
  'users.unlock': 'support',
  'users.metadata': 'admin',
  'users.role': 'super_admin',
}

describe('consoleRank', () => {
  it('orders read-only < support < admin < owner and gives an ordinary account none', () => {
    expect(consoleRank('user')).toBe(0)
    expect(consoleRank(undefined)).toBe(0)
    expect(consoleRank(null)).toBe(0)
    expect(consoleRank('read_only')).toBe(1)
    expect(consoleRank('support')).toBe(2)
    expect(consoleRank('admin')).toBe(3)
    expect(consoleRank('super_admin')).toBe(4)
  })

  it('reads the profile wire form of the owner and any case', () => {
    expect(consoleRank('superadmin')).toBe(4)
    expect(consoleRank('owner')).toBe(4)
    expect(consoleRank('SuperAdmin')).toBe(4)
    expect(consoleRank('READ_ONLY')).toBe(1)
  })

  it('treats a role it does not know as no console role', () => {
    expect(consoleRank('platform_admin')).toBe(0)
    expect(consoleRank('readonly')).toBe(0)
    expect(consoleRank('')).toBe(0)
  })

  it('says who is a console member and who owns the console', () => {
    expect(isConsoleMember('read_only')).toBe(true)
    expect(isConsoleMember('support')).toBe(true)
    expect(isConsoleMember('user')).toBe(false)
    expect(isOwnerRole('superadmin')).toBe(true)
    expect(isOwnerRole('admin')).toBe(false)
  })
})

describe('can', () => {
  it('allows a capability to a role at or above its minimum', () => {
    expect(can('read_only', 'stats.read', caps)).toBe(true)
    expect(can('read_only', 'users.read', caps)).toBe(false)
    expect(can('support', 'users.unlock', caps)).toBe(true)
    expect(can('support', 'users.metadata', caps)).toBe(false)
    expect(can('admin', 'users.metadata', caps)).toBe(true)
    expect(can('admin', 'users.role', caps)).toBe(false)
    expect(can('superadmin', 'users.role', caps)).toBe(true)
  })

  it('never allows an ordinary account', () => {
    for (const cap of Object.keys(caps)) expect(can('user', cap, caps)).toBe(false)
  })

  it('fails closed: no payload yet, or a capability the server did not name', () => {
    expect(can('super_admin', 'users.role', null)).toBe(false)
    expect(can('super_admin', 'users.role', undefined)).toBe(false)
    expect(can('super_admin', 'something.new', caps)).toBe(false)
  })
})

describe('canSeeNavItem', () => {
  it('uses the capability when the item has one, and Admin otherwise', () => {
    expect(canSeeNavItem('read_only', 'stats.read', caps)).toBe(true)
    expect(canSeeNavItem('read_only', 'users.read', caps)).toBe(false)
    expect(canSeeNavItem('support', undefined, caps)).toBe(false)
    expect(canSeeNavItem('admin', undefined, caps)).toBe(true)
  })

  it('shows an admin the console while the matrix loads, and nobody below Admin', () => {
    expect(canSeeNavItem('admin', 'users.read', null)).toBe(true)
    expect(canSeeNavItem('support', 'users.read', null)).toBe(false)
  })
})

describe('labels', () => {
  it('calls the support role "Console support", never "Support" alone', () => {
    expect(consoleRoleLabel('support')).toBe('Console support')
    expect(consoleRoleLabel('read_only')).toBe('Read-only')
    expect(consoleRoleLabel('admin')).toBe('Admin')
    expect(consoleRoleLabel('superadmin')).toBe('Owner')
    expect(consoleRoleLabel('user')).toBe('User')
    for (const r of ROLE_CHOICES) expect(consoleRoleLabel(r)).not.toBe('Support')
  })

  it('offers the five values, the four console ones under the Console team heading', () => {
    expect(ROLE_CHOICES).toEqual(['user', 'read_only', 'support', 'admin', 'super_admin'])
    expect(CONSOLE_TEAM_ROLES).toEqual(['read_only', 'support', 'admin', 'super_admin'])
  })
})
