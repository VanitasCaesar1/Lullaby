// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { AdminApiError, type HookSubscription } from '@/lib/api-helpers'

const hook = (over: Partial<HookSubscription>): HookSubscription => ({
  id: 'h1', url: 'https://hooks.example.com', events: [], include_pii: false, enabled: true,
  description: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z', ...over,
})

const api = vi.hoisted(() => ({ listHooks: vi.fn(), listHookEvents: vi.fn(), suspendOrgHook: vi.fn() }))

vi.mock('@/lib/api-helpers', async (original) => ({ ...(await original<object>()), ...api }))

vi.mock('@/lib/auth', () => ({ useAuth: () => [{ isAdmin: false, user: { id: 'u1' } }] }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: () => ({ ready: true, collect: async () => 'proof', answer: async () => ({ proof: 'proof' }), fields: null }),
}))

import Webhooks from './Webhooks'

afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('Webhooks, as a role that may not read the full address', () => {
  it('shows the scheme and host and says the rest is hidden', async () => {
    api.listHookEvents.mockResolvedValue([])
    api.listHooks.mockResolvedValue([hook({ url_masked: true })])
    render(<Webhooks />)
    expect(await screen.findByText('https://hooks.example.com')).toBeTruthy()
    expect(screen.getByText('Path hidden')).toBeTruthy()
  })

  it('shows an unmasked address as it is, with no hint', async () => {
    api.listHookEvents.mockResolvedValue([])
    api.listHooks.mockResolvedValue([hook({ url: 'https://hooks.example.com/in/secret-token' })])
    render(<Webhooks />)
    expect(await screen.findByText('https://hooks.example.com/in/secret-token')).toBeTruthy()
    expect(screen.queryByText('Path hidden')).toBeNull()
  })
})

describe('Webhooks, with an organization\'s webhook in the list', () => {
  const orgHook = hook({ id: 'o1', url: 'https://hooks.acme.example', url_masked: true, organization_id: '0b6c5f7a-1111-4222-8333-444455556666' })
  const platformHook = hook({ id: 'p1', url: 'https://platform.example.com' })

  it('shows its organization, offers only suspend and delete, and filters by owner', async () => {
    api.listHookEvents.mockResolvedValue([])
    api.listHooks.mockResolvedValue([platformHook, orgHook])
    render(<Webhooks />)
    expect(await screen.findByText('https://hooks.acme.example')).toBeTruthy()
    expect(screen.getByText('0b6c5f7a')).toBeTruthy()
    // One platform row has Test, Edit and Rotate; the organization's has Suspend instead.
    expect(screen.getAllByRole('button', { name: /Rotate secret/ })).toHaveLength(1)
    expect(screen.getAllByRole('button', { name: /^Edit/ })).toHaveLength(1)
    expect(screen.getAllByRole('button', { name: /Suspend/ })).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: 'Organizations' }))
    expect(screen.queryByText('https://platform.example.com')).toBeNull()
    expect(screen.getByText('https://hooks.acme.example')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Platform' }))
    expect(screen.queryByText('https://hooks.acme.example')).toBeNull()
  })

  it('names the organization when the server sends its name', async () => {
    api.listHookEvents.mockResolvedValue([])
    api.listHooks.mockResolvedValue([{ ...orgHook, organization_name: 'Northwind Traders' }])
    render(<Webhooks />)
    expect(await screen.findByText('Northwind Traders')).toBeTruthy()
    expect(screen.queryByText('0b6c5f7a')).toBeNull()
  })

  it('suspends without a proof, and says when the worker did it', async () => {
    api.listHookEvents.mockResolvedValue([])
    api.listHooks.mockResolvedValue([orgHook])
    api.suspendOrgHook.mockResolvedValue({})
    render(<Webhooks />)
    fireEvent.click(await screen.findByRole('button', { name: /Suspend/ }))
    await waitFor(() => expect(api.suspendOrgHook).toHaveBeenCalledWith('o1', true))
    cleanup()
    api.listHooks.mockResolvedValue([{ ...orgHook, suspended_at: '2026-11-02T00:00:00Z', suspended_by: 'system' }])
    render(<Webhooks />)
    expect(await screen.findByText('Suspended automatically')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Lift suspension/ })).toBeTruthy()
  })
})

describe('Webhooks, the event list in the add dialog', () => {
  it('offers the events the server lists', async () => {
    api.listHookEvents.mockResolvedValue([{ event: 'Security.Alert', description: 'A security event.' }])
    api.listHooks.mockResolvedValue([hook({})])
    render(<Webhooks />)
    await screen.findByText('https://hooks.example.com')
    fireEvent.click(screen.getAllByRole('button', { name: /Add webhook/ })[0])
    expect(await screen.findByText('Security.Alert')).toBeTruthy()
  })

  it('shows the error with a retry when the list cannot be loaded, and offers the events after it', async () => {
    api.listHookEvents.mockRejectedValueOnce(new AdminApiError(500, 'Server error', { error: 'internal_error', message: 'Server error' }))
    api.listHookEvents.mockResolvedValue([{ event: 'Security.Alert', description: '' }])
    api.listHooks.mockResolvedValue([hook({})])
    render(<Webhooks />)
    await screen.findByText('https://hooks.example.com')
    fireEvent.click(screen.getAllByRole('button', { name: /Add webhook/ })[0])
    expect(await screen.findByText('Something went wrong on our side. Try again in a moment.')).toBeTruthy()
    expect(screen.queryByText('Security.Alert')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Try again/ }))
    expect(await screen.findByText('Security.Alert')).toBeTruthy()
    expect(screen.queryByText('Something went wrong on our side. Try again in a moment.')).toBeNull()
  })
})
