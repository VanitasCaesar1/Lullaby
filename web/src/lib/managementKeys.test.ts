import { describe, expect, it } from 'vitest'
import { createRequest, sortKeys, statusTag, toggleScope, type ManagementKeyRow } from './managementKeys'

const scopes = [
  { scope: 'admin:read', description: '' },
  { scope: 'admin:users', description: '' },
  { scope: 'admin:clients', description: '' },
]

function row(over: Partial<ManagementKeyRow>): ManagementKeyRow {
  return {
    id: 'id', display: 'lsa_dev_abc…wxyz', name: 'ci', scopes: ['admin:read'], status: 'active',
    created_by: 'u', created_at: '2026-11-01T00:00:00Z', expires_at: '2027-01-01T00:00:00Z',
    last_used_at: null, revoked_at: null, revoked_by: null, ...over,
  }
}

describe('management keys', () => {
  it('builds a create body and refuses an incomplete form', () => {
    expect(createRequest('  terraform ', ['admin:clients'], '90')).toEqual({
      ok: true, body: { name: 'terraform', scopes: ['admin:clients'], expires_in_days: 90 },
    })
    expect(createRequest('', ['admin:read'], '90').ok).toBe(false)
    expect(createRequest('x'.repeat(101), ['admin:read'], '90').ok).toBe(false)
    expect(createRequest('ci', [], '90').ok).toBe(false)
    expect(createRequest('ci', ['admin:read'], '0').ok).toBe(false)
    expect(createRequest('ci', ['admin:read'], '366').ok).toBe(false)
  })

  it('toggles scopes in the server order', () => {
    expect(toggleScope(scopes, ['admin:clients'], 'admin:read')).toEqual(['admin:read', 'admin:clients'])
    expect(toggleScope(scopes, ['admin:read', 'admin:clients'], 'admin:read')).toEqual(['admin:clients'])
  })

  it('lists live keys first and tags each status', () => {
    const sorted = sortKeys([
      row({ id: 'old', status: 'revoked', created_at: '2026-11-20T00:00:00Z' }),
      row({ id: 'a', created_at: '2026-11-02T00:00:00Z' }),
      row({ id: 'b', created_at: '2026-11-03T00:00:00Z' }),
    ])
    expect(sorted.map((k) => k.id)).toEqual(['b', 'a', 'old'])
    expect(statusTag(row({})).label).toBe('Active')
    expect(statusTag(row({ status: 'expired' })).label).toBe('Expired')
    expect(statusTag(row({ status: 'revoked' })).tone).toBe('error')
  })
})
