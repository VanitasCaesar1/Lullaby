// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

const api = vi.hoisted(() => ({ initiate: vi.fn(), confirm: vi.fn() }))
const stepUp = vi.hoisted(() => ({ purposes: [] as Array<string | undefined> }))

vi.mock('@/lib/api', async (original) => ({ ...(await original<object>()), mergeApi: api }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ isAdmin: false, user: { id: 'u1' } }] }))
// The proof itself is the step-up component's business (tested with it); here it is always ready and says which
// purpose the dialog asked for.
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: (purpose?: string) => {
    stepUp.purposes.push(purpose)
    return { ready: true, collect: async () => 'proof-1', answer: async () => ({ proof: 'proof-1' }), fields: null }
  },
}))

import { AccountMerge } from './AccountMerge'

describe('starting an account merge', () => {
  afterEach(() => { cleanup(); vi.clearAllMocks(); stepUp.purposes = [] })

  it('asks the person to confirm it is them before it calls the server, and sends the proof with the call', async () => {
    api.initiate.mockResolvedValue({
      merge_id: 'm1', donor_id: 'd1', survivor_id: 'u1', credentials_to_move: 1, code_channel: 'email', message: '',
    })
    render(<AccountMerge />)
    fireEvent.change(screen.getByLabelText('Account to merge'), { target: { value: 'other@example.com' } })
    fireEvent.click(screen.getByRole('button', { name: /Continue/ }))

    // The dialog opens for the `account_merge` purpose; nothing has been sent yet.
    await screen.findByText('Confirm it\'s you')
    expect(stepUp.purposes).toContain('account_merge')
    expect(api.initiate).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Send code' }))
    await waitFor(() => expect(api.initiate).toHaveBeenCalledWith('other@example.com', 'email', 'proof-1'))
    await screen.findByText('Verify & confirm')
  })

  it('keeps the dialog open with the server\'s message when the call is refused', async () => {
    api.initiate.mockRejectedValue(new Error('No account found with that identifier'))
    render(<AccountMerge />)
    fireEvent.change(screen.getByLabelText('Account to merge'), { target: { value: 'nobody@example.com' } })
    fireEvent.click(screen.getByRole('button', { name: /Continue/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Send code' }))
    await screen.findByText(/No account found/)
    expect(screen.queryByText('Verify & confirm')).toBeNull()
  })
})
