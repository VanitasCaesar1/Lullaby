// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

import { ApiError } from '@/lib/api'
import type { UserDetailData } from '@/lib/api/users'

const api = vi.hoisted(() => ({
  mfa: vi.fn(), identities: vi.fn(), devices: vi.fn(), sendSignInLink: vi.fn(),
}))
const stepUp = vi.hoisted(() => ({ purposes: [] as Array<string | undefined> }))

// Only the server calls are replaced; `signInLinkRefusal` is the real one.
vi.mock('@/lib/api/users', async (original) => ({ ...(await original<object>()), usersApi: api }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ isAdmin: false, user: { id: 'me' } }] }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: (purpose?: string) => {
    stepUp.purposes.push(purpose)
    return { ready: true, collect: async () => 'proof', answer: async () => ({ proof: 'proof' }), fields: null }
  },
}))

import { SecurityTab } from './SecurityTab'

const person = (over: Partial<UserDetailData> = {}): UserDetailData => ({
  id: 'u1', email: 'asha@example.com', email_verified: true, phone_verified: false, phone_only: false,
  status: 'active', role: 'user', created_at: '2026-11-01T00:00:00Z', mfa_enabled: false,
  failed_login_attempts: 0, locked: false, suspension: null, invitation: null, ...over,
})

const show = (props: { user?: UserDetailData; canSendSignInLink?: boolean; onNotice?: (t: string) => void } = {}) =>
  render(
    <SecurityTab
      user={props.user ?? person()}
      isSelf={false}
      canVerify={false}
      canRemoveFactors={false}
      canSendSignInLink={props.canSendSignInLink ?? true}
      onUser={() => {}}
      onNotice={props.onNotice ?? (() => {})}
    />,
  )

const openDialog = () => fireEvent.click(screen.getAllByRole('button', { name: 'Send link' }).at(-1)!)

afterEach(() => { cleanup(); vi.clearAllMocks(); stepUp.purposes = [] })

describe('the "Send sign-in link" action on a user', () => {
  it('is offered only to a role that may send it', () => {
    api.mfa.mockResolvedValue({ totp_enabled: false, backup_codes_remaining: 0, passkeys: [] })
    api.identities.mockResolvedValue([])
    api.devices.mockResolvedValue([])
    show({ canSendSignInLink: false })
    expect(screen.queryByText('Send a sign-in link')).toBeNull()
    cleanup()
    show()
    expect(screen.getByText('Send a sign-in link')).toBeTruthy()
  })

  it('asks first, then sends once with no step-up proof, and says it went to the verified email', async () => {
    api.mfa.mockResolvedValue({ totp_enabled: false, backup_codes_remaining: 0, passkeys: [] })
    api.identities.mockResolvedValue([])
    api.devices.mockResolvedValue([])
    api.sendSignInLink.mockResolvedValue({ sent: true })
    const onNotice = vi.fn()
    show({ onNotice })

    openDialog()
    await screen.findByText('Send a sign-in link?')
    expect(api.sendSignInLink).not.toHaveBeenCalled()
    // A support repair: the dialog asks for no proof of the administrator.
    expect(stepUp.purposes.every((p) => p === undefined)).toBe(true)

    fireEvent.click(screen.getAllByRole('button', { name: 'Send link' }).at(-1)!)
    await waitFor(() => expect(api.sendSignInLink).toHaveBeenCalledWith('u1'))
    await waitFor(() => expect(onNotice).toHaveBeenCalledTimes(1))
    expect(onNotice.mock.calls[0][0]).toMatch(/sent to the verified email/)
  })

  it('shows the server refusal in words and keeps the dialog open', async () => {
    api.mfa.mockResolvedValue({ totp_enabled: false, backup_codes_remaining: 0, passkeys: [] })
    api.identities.mockResolvedValue([])
    api.devices.mockResolvedValue([])
    api.sendSignInLink.mockRejectedValue(
      new ApiError(409, 'This account has no verified email address', { error: 'no_verified_email', message: 'x' }),
    )
    const onNotice = vi.fn()
    show({ onNotice })

    openDialog()
    await screen.findByText('Send a sign-in link?')
    fireEvent.click(screen.getAllByRole('button', { name: 'Send link' }).at(-1)!)
    await screen.findByText(/no verified email address, so there is nowhere safe/)
    expect(screen.getByText('Send a sign-in link?')).toBeTruthy()
    expect(onNotice).not.toHaveBeenCalled()
  })

  it('cannot be started for a phone-only account or one that is not active', () => {
    api.mfa.mockResolvedValue({ totp_enabled: false, backup_codes_remaining: 0, passkeys: [] })
    api.identities.mockResolvedValue([])
    api.devices.mockResolvedValue([])
    for (const user of [person({ phone_only: true }), person({ status: 'suspended' })]) {
      show({ user })
      const row = screen.getByText('Send a sign-in link').closest('li, div')!.parentElement!
      expect((row.querySelector('button') as HTMLButtonElement).disabled).toBe(true)
      cleanup()
    }
  })
})
