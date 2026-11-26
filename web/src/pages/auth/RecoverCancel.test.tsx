// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

const api = vi.hoisted(() => ({ apiPost: vi.fn(), friendlyError: (e: unknown) => String((e as Error).message ?? e) }))
vi.mock('@/lib/api-helpers', () => api)
vi.mock('@/components/auth/SignInFrame', () => ({ SignInFrame: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }))

import { RecoverCancel, RecoverCancelRoute } from './RecoverCancel'

afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('the "this was not me" page', () => {
  it('sends nothing until the button is pressed, then cancels with the link token', async () => {
    api.apiPost.mockResolvedValue({ cancelled: true })
    render(<RecoverCancel token="abc123" />)
    expect(api.apiPost).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel the recovery' }))
    await waitFor(() => expect(screen.getByText('Recovery cancelled')).toBeTruthy())
    expect(api.apiPost).toHaveBeenCalledWith('/recovery/hold/cancel', { token: 'abc123' })
  })

  it('shows the refusal and lets the person try again', async () => {
    api.apiPost.mockRejectedValue(new Error('invalid_token'))
    render(<RecoverCancel token="stale" />)
    fireEvent.click(screen.getByRole('button', { name: 'Cancel the recovery' }))
    await waitFor(() => expect(screen.getByText('invalid_token')).toBeTruthy())
    expect(screen.getByRole('button', { name: 'Cancel the recovery' })).toBeTruthy()
  })

  it('says the link is incomplete when it has no token', () => {
    render(<RecoverCancel token="" />)
    expect(screen.getByText('Link incomplete')).toBeTruthy()
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('takes the token out of the address after reading it, and still cancels with it', async () => {
    api.apiPost.mockResolvedValue({ cancelled: true })
    window.history.replaceState(null, '', '/recover/cancel?token=secret-token')
    render(<RecoverCancelRoute />)
    expect(window.location.search).toBe('')
    expect(window.location.pathname).toBe('/recover/cancel')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel the recovery' }))
    await waitFor(() => expect(screen.getByText('Recovery cancelled')).toBeTruthy())
    expect(api.apiPost).toHaveBeenCalledWith('/recovery/hold/cancel', { token: 'secret-token' })
  })
})
