// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import type { OrgWebhook, OrgWebhookList } from '@/lib/orgWebhooks'

const hook = (over: Partial<OrgWebhook> = {}): OrgWebhook => ({
  id: 'h1', organization_id: 'o1', url: 'https://hooks.example.com/in', events: ['Security.Alert'], include_pii: false, enabled: true,
  description: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z', suspended_at: null, suspended_by: null, ...over,
})
const list = (over: Partial<OrgWebhookList> = {}): OrgWebhookList => ({
  webhooks: [], allowed_events: [{ event: 'Security.Alert', description: 'A security event.' }], limit: 5, can_send_personal_data: false, ...over,
})

const api = vi.hoisted(() => ({ orgWebhooks: { list: vi.fn(), deliveries: vi.fn() } }))
vi.mock('@/lib/api-helpers', async (original) => ({ ...(await original<object>()), ...api }))
const auth = vi.hoisted(() => ({ isAdmin: false }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ isAdmin: auth.isAdmin, user: { id: 'u1' } }] }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: () => ({ ready: true, collect: async () => 'proof', answer: async () => ({ proof: 'proof' }), fields: null }),
}))

import { OrgWebhooksSection } from './OrgWebhooksSection'

afterEach(() => { cleanup(); vi.clearAllMocks(); auth.isAdmin = false })

describe('OrgWebhooksSection', () => {
  it('a seat sees its hooks, the events chosen and every action', async () => {
    api.orgWebhooks.list.mockResolvedValue(list({ webhooks: [hook({ description: 'Billing' })] }))
    render(<OrgWebhooksSection orgId="o1" myScopes={['org:credentials:write']} />)
    expect(await screen.findByText('https://hooks.example.com/in')).toBeTruthy()
    expect(screen.getByText('Security.Alert')).toBeTruthy()
    for (const name of [/Deliveries/, /Test/, /Edit/, /Rotate secret/, /Delete/]) expect(screen.getByRole('button', { name })).toBeTruthy()
    expect((screen.getByRole('button', { name: /Add webhook/ }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('a suspension is shown with its reason, and the hook cannot be tested', async () => {
    api.orgWebhooks.list.mockResolvedValue(list({ webhooks: [hook({ suspended_at: '2026-11-02T00:00:00Z', suspended_by: 'system' })] }))
    render(<OrgWebhooksSection orgId="o1" myScopes={['org:credentials:write']} />)
    expect(await screen.findByText(/Suspended automatically after 50 failed deliveries in a row/)).toBeTruthy()
    expect((screen.getByRole('button', { name: /Test/ }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('a platform administrator reads: no write button is offered', async () => {
    auth.isAdmin = true
    api.orgWebhooks.list.mockResolvedValue(list({ webhooks: [hook({ url: 'https://hooks.example.com', url_masked: true })] }))
    render(<OrgWebhooksSection orgId="o1" myScopes={[]} />)
    expect(await screen.findByText('Path hidden')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Deliveries/ })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Rotate secret/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Delete/ })).toBeNull()
    expect((screen.getByRole('button', { name: /Add webhook/ }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('a seat that is not in this organization itself is told whose job it is', async () => {
    const { ApiError } = await import('@/lib/api')
    api.orgWebhooks.list.mockRejectedValue(new ApiError(403, 'insufficient_organization_scope', 'no'))
    render(<OrgWebhooksSection orgId="o1" myScopes={[]} />)
    expect(await screen.findByText('Managed by a seat in this organization')).toBeTruthy()
  })

  it('the add button is off at the limit', async () => {
    api.orgWebhooks.list.mockResolvedValue(list({ webhooks: [1, 2, 3, 4, 5].map((n) => hook({ id: `h${n}` })) }))
    render(<OrgWebhooksSection orgId="o1" myScopes={['org:credentials:write']} />)
    await screen.findAllByText('https://hooks.example.com/in')
    expect((screen.getByRole('button', { name: /Add webhook/ }) as HTMLButtonElement).disabled).toBe(true)
  })
})
