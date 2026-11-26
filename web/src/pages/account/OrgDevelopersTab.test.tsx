// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ApiKeyRow, CreatedApiKey } from '@/lib/developerCredentials'

const SECRET = 'lsk_dev_QQQQQQQQQQQQQQQQQQQQQQ.ONETIMESECRETONETIMESECRETONETIMESECRET0123'

const row: ApiKeyRow = {
  id: 'QQQQQQQQQQQQQQQQQQQQQQ', display: 'lsk_dev_QQQQQQ…0123', name: 'Billing sync', scopes: ['events:read'], status: 'active',
  created_by: 'u1', created_at: '2026-11-01T00:00:00Z', expires_at: '2027-01-30T00:00:00Z', last_used_at: null, revoked_at: null, revoked_by: null,
}

const api = vi.hoisted(() => ({
  keys: vi.fn(),
  apps: vi.fn(),
  scopes: vi.fn(),
  createKey: vi.fn(),
  revokeKey: vi.fn(),
  createApp: vi.fn(),
  disableApp: vi.fn(),
  createCredential: vi.fn(),
  revokeCredential: vi.fn(),
}))

vi.mock('@/lib/api-helpers', async (original) => ({ ...(await original<object>()), orgDevelopers: api }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ isAdmin: false, user: { id: 'u1' } }] }))
// The proof itself is the step-up component's business (tested with it); here it is always ready.
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: () => ({ ready: true, collect: async () => 'proof', answer: async () => ({ proof: 'proof' }), fields: null }),
}))

import { OrgDevelopersTab } from './OrgDevelopersTab'

const scopes = { scopes: [], roles: [], my_scopes: ['org:members:write', 'org:credentials:write'] }

function setup() {
  api.keys.mockResolvedValue({ api_keys: [] })
  api.apps.mockResolvedValue({ machine_apps: [] })
  api.scopes.mockResolvedValue({ scopes: [{ name: 'events:read', description: 'Read the event feed' }] })
  const created: CreatedApiKey = { key: SECRET, api_key: row }
  api.createKey.mockResolvedValue(created)
  return render(<OrgDevelopersTab orgId="o1" scopes={scopes} />)
}

/** How many times `text` is on the page, in the text a person can read. */
const occurrences = (text: string) => (document.body.textContent ?? '').split(text).length - 1

async function createAKey() {
  fireEvent.click(await screen.findByRole('button', { name: /Create key/ }))
  fireEvent.change(await screen.findByLabelText('Name'), { target: { value: 'Billing sync' } })
  fireEvent.click(await screen.findByRole('button', { name: 'events:read' }))
  const submit = document.querySelector('button[form="create-api-key"]') as HTMLButtonElement
  await waitFor(() => expect(submit.disabled).toBe(false))
  fireEvent.click(submit)
}

describe('the one-time secret dialog', () => {
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('appears once after a key is created, holds the secret, and is gone when it is dismissed', async () => {
    setup()
    expect(occurrences(SECRET)).toBe(0)
    await createAKey()

    // The create call carried the proof and the checked body.
    await waitFor(() => expect(api.createKey).toHaveBeenCalledTimes(1))
    expect(api.createKey).toHaveBeenCalledWith('o1', { name: 'Billing sync', scopes: ['events:read'], expires_in_days: 90 }, 'proof')

    // The dialog shows the secret, once, and says it is the only time.
    const shown = await screen.findByTestId('one-time-secret')
    expect(shown.textContent).toBe(SECRET)
    expect(occurrences(SECRET)).toBe(1)
    expect(document.body.textContent).toMatch(/only time it is shown/)
    // The list behind it has the key by its display, never by its secret.
    expect(document.body.textContent).toContain('lsk_dev_QQQQQQ…0123')

    // Dismissed: the secret is nowhere on the page, and the key stays listed.
    fireEvent.click(screen.getByRole('button', { name: 'I have copied it' }))
    await waitFor(() => expect(screen.queryByTestId('one-time-secret')).toBeNull())
    expect(occurrences(SECRET)).toBe(0)
    expect(document.body.textContent).toContain('Billing sync')
    expect(api.createKey).toHaveBeenCalledTimes(1)
  })

  it('does not come back when the lists are loaded again', async () => {
    api.keys.mockResolvedValue({ api_keys: [row] })
    setup()
    api.keys.mockResolvedValue({ api_keys: [row] })
    await createAKey()
    await screen.findByTestId('one-time-secret')
    fireEvent.click(screen.getByRole('button', { name: 'I have copied it' }))
    await waitFor(() => expect(screen.queryByTestId('one-time-secret')).toBeNull())
    // Revoking reloads nothing that holds it, and no later render brings it back.
    api.revokeKey.mockResolvedValue(undefined)
    fireEvent.click(screen.getAllByRole('button', { name: /Revoke key Billing sync/ })[0])
    fireEvent.click(await screen.findByRole('button', { name: 'Revoke key' }))
    await waitFor(() => expect(api.revokeKey).toHaveBeenCalledWith('o1', row.id))
    expect(occurrences(SECRET)).toBe(0)
  })
})
