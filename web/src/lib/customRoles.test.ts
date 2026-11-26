import { describe, expect, it } from 'vitest'
import {
  ADMIN_SCOPES, adminScopesIn, diffScopes, diffText, groupScopes, involvesAdministrative, isAdministrative,
  MAX_CUSTOM_ROLES, MAX_SCOPES, pendingInvitationsNaming, RESERVED_SLUGS, roleProblem, slugFromName, slugProblem,
  vocabularyOf,
} from './customRoles'

const ALL = [
  'org:appointments:read', 'org:appointments:write', 'org:billing:write', 'org:credentials:write', 'org:members:read',
  'org:members:write', 'org:patients:read', 'org:patients:write', 'org:prescriptions:write', 'org:settings:write',
]

describe('administrative scopes', () => {
  it('are the four the server asks an owner and a proof for', () => {
    expect([...ADMIN_SCOPES].sort()).toEqual(['org:billing:write', 'org:credentials:write', 'org:members:write', 'org:settings:write'])
    expect(isAdministrative('org:billing:write')).toBe(true)
    expect(isAdministrative('org:members:read')).toBe(false)
    expect(adminScopesIn(ALL)).toHaveLength(4)
  })

  it('make a save an owner\'s change when they are in the role before or after the edit', () => {
    expect(involvesAdministrative(['org:patients:read'], ['org:patients:read', 'org:appointments:read'])).toBe(false)
    expect(involvesAdministrative(['org:patients:read'], ['org:patients:read', 'org:billing:write'])).toBe(true)
    // Taking one away is as much a change as adding one.
    expect(involvesAdministrative(['org:settings:write', 'org:patients:read'], ['org:patients:read'])).toBe(true)
    expect(involvesAdministrative([], [])).toBe(false)
  })
})

describe('grouping', () => {
  it('lists scopes by area in a fixed order, administrative ones marked by name not position', () => {
    const groups = groupScopes(['org:prescriptions:write', 'org:billing:write', 'org:members:read', 'org:patients:read', 'org:appointments:write'])
    expect(groups.map((g) => g.id)).toEqual(['members', 'billing', 'patients', 'appointments', 'prescriptions'])
    expect(groups[0].scopes).toEqual(['org:members:read'])
    expect(groups.every((g) => g.label.length > 0)).toBe(true)
  })

  it('keeps an unknown scope under Other rather than dropping it', () => {
    const groups = groupScopes(['org:future:read', 'org:members:write'])
    expect(groups.map((g) => g.id)).toEqual(['members', 'other'])
    expect(groups[1].scopes).toEqual(['org:future:read'])
  })

  it('offers only the scopes the organization may use, sorted', () => {
    expect(vocabularyOf({ scopes: [{ name: 'org:patients:read' }, { name: 'org:billing:write' }], roles: [{ scopes: ['org:billing:write'] }] }))
      .toEqual(['org:billing:write'])
    // A scope no template role carries cannot be used, as on the server.
    expect(vocabularyOf({ scopes: [{ name: 'org:a' }], roles: [] })).toEqual([])
  })
})

describe('the slug, as the server checks it', () => {
  it('accepts 2 to 40 lower-case letters, digits and single hyphens', () => {
    for (const ok of ['front-desk', 'ab', 'ward-7', 'a1-b2-c3', 'x'.repeat(40)]) expect(slugProblem(ok), ok).toBeNull()
  })

  it('refuses the shapes the database check refuses', () => {
    for (const bad of ['', 'a', 'Front', 'front_desk', '-front', 'front-', 'front--desk', 'x'.repeat(41), 'front desk']) {
      expect(slugProblem(bad), bad).toMatch(/2 to 40/)
    }
  })

  it('refuses every template role name and anything that starts with custom', () => {
    expect(RESERVED_SLUGS).toHaveLength(13)
    for (const name of RESERVED_SLUGS) expect(slugProblem(name.replace(/_/g, '-')) ?? slugProblem(name), name).not.toBeNull()
    expect(slugProblem('owner')).toMatch(/reserved/)
    expect(slugProblem('admin')).toMatch(/reserved/)
    expect(slugProblem('custom')).toMatch(/reserved/)
    expect(slugProblem('custom-ward')).toMatch(/reserved/)
    expect(slugProblem('customer-care')).toMatch(/reserved/)
    // The wire name is custom:<slug>, so a hyphenated near-miss is fine.
    expect(slugProblem('lab-tech')).toBeNull()
    expect(slugProblem('ward-nurse')).toBeNull()
  })

  it('is suggested from the display name', () => {
    expect(slugFromName('Front desk + billing')).toBe('front-desk-billing')
    expect(slugFromName('  Ward  Nurse (night) ')).toBe('ward-nurse-night')
    expect(slugFromName('Ünïcode name')).toBe('n-code-name')
    expect(slugFromName('x'.repeat(60))).toHaveLength(40)
    expect(slugFromName('')).toBe('')
  })
})

describe('a role as typed', () => {
  const ok = { slug: 'front-desk', display_name: 'Front desk', description: '', scopes: ['org:patients:read'] }

  it('needs a name, a good slug and 1 to 12 scopes', () => {
    expect(roleProblem(ok)).toBeNull()
    expect(roleProblem({ ...ok, display_name: '  ' })).toMatch(/name/i)
    expect(roleProblem({ ...ok, display_name: 'x'.repeat(61) })).toMatch(/60/)
    expect(roleProblem({ ...ok, description: 'x'.repeat(301) })).toMatch(/300/)
    expect(roleProblem({ ...ok, scopes: [] })).toMatch(/at least one/i)
    expect(roleProblem({ ...ok, scopes: Array.from({ length: MAX_SCOPES + 1 }, (_, i) => `org:x${i}:read`) })).toMatch(/12/)
    expect(roleProblem({ ...ok, slug: 'owner' })).toMatch(/reserved/)
    expect(MAX_CUSTOM_ROLES).toBe(20)
  })

  it('skips the slug check when only editing (the slug never changes)', () => {
    expect(roleProblem({ ...ok, slug: 'owner' }, { editing: true })).toBeNull()
  })
})

describe('the preview of a change', () => {
  it('names what a save adds and removes, in a stable order', () => {
    const diff = diffScopes(['org:patients:read', 'org:settings:write'], ['org:patients:read', 'org:billing:write', 'org:appointments:read'])
    expect(diff).toEqual({ added: ['org:appointments:read', 'org:billing:write'], removed: ['org:settings:write'] })
    expect(diffScopes(['a'], ['a'])).toEqual({ added: [], removed: [] })
  })

  it('says how many members and pending invitations are affected', () => {
    const diff = { added: ['org:billing:write'], removed: [] }
    expect(diffText(diff, { members: 3, invitations: 0 })).toBe('Adds org:billing:write. 3 members affected.')
    expect(diffText(diff, { members: 1, invitations: 2 })).toBe('Adds org:billing:write. 1 member and 2 pending invitations affected.')
    expect(diffText({ added: ['org:a:read', 'org:b:read'], removed: ['org:c:write'] }, { members: 0, invitations: 1 }))
      .toBe('Adds org:a:read and org:b:read. Removes org:c:write. 1 pending invitation affected.')
    expect(diffText({ added: [], removed: [] }, { members: 4, invitations: 0 })).toBe('No change to the permissions.')
    expect(diffText({ added: ['org:a:read'], removed: [] }, { members: 0, invitations: 0 })).toBe('Adds org:a:read. Nobody holds this role yet.')
  })

  it('counts only the pending invitations that name the role', () => {
    const inv = [
      { status: 'pending', custom_role_ids: ['r1'] },
      { status: 'pending', custom_role_ids: ['r1', 'r2'] },
      { status: 'accepted', custom_role_ids: ['r1'] },
      { status: 'pending', custom_role_ids: ['r2'] },
      { status: 'pending' },
    ]
    expect(pendingInvitationsNaming('r1', inv)).toBe(2)
    expect(pendingInvitationsNaming('r3', inv)).toBe(0)
  })
})
