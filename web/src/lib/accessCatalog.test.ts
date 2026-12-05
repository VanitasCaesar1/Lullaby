import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { holdersText, missingOwnerScopes, orgScopeNameProblem, roleNameProblem } from './accessCatalog'

describe('access catalog names', () => {
  it('accepts the role names the server accepts', () => {
    for (const good of ['editor', 'billing_admin', 'ops-lead', 'r2']) expect(roleNameProblem(good)).toBeNull()
    for (const bad of ['', 'e', 'Editor', '1st', '_x', 'a b', 'a:b', 'x'.repeat(41)]) {
      expect(roleNameProblem(bad)).not.toBeNull()
    }
  })

  it('keeps custom names for custom roles and org: names for Lullaby', () => {
    expect(roleNameProblem('custom_x', true)).toMatch(/reserved/)
    expect(roleNameProblem('custom_x')).toBeNull()
    expect(orgScopeNameProblem('org:projects:write')).toMatch(/reserved/)
    expect(orgScopeNameProblem('projects:write')).toBeNull()
    expect(orgScopeNameProblem('Projects')).toMatch(/projects:write/)
  })

  it('says what the owner would lose and counts holders', () => {
    expect(missingOwnerScopes(['org:members:read'])).toContain('org:billing:write')
    expect(holdersText(0, 'seat')).toBe('No seats')
    expect(holdersText(1, 'account')).toBe('1 account')
    expect(holdersText(3, 'seat')).toBe('3 seats')
  })
})

describe('console wiring', () => {
  const read = (p: string) => readFileSync(new URL(p, import.meta.url), 'utf8')
  it('routes, lists and guards the page', () => {
    expect(read('../App.tsx')).toContain("'/dashboard/roles'")
    expect(read('../components/shell/nav.ts')).toContain("cap: 'access_catalog.read'")
    expect(read('./api/console.ts')).toContain("'console_access_catalog_change'")
  })
})
