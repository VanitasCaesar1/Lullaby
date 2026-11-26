// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

const api = vi.hoisted(() => ({
  withTotp: vi.fn().mockResolvedValue({ proof_token: 'spt_totp' }),
  withPasskey: vi.fn().mockResolvedValue({ proof_token: 'spt_passkey' }),
  withCode: vi.fn(),
  sendCode: vi.fn(),
}))

vi.mock('@/lib/auth', () => ({ useAuth: () => [{ user: { has_totp: true, has_passkeys: false } }] }))
vi.mock('@/lib/api/console', () => ({ stepUpApi: api }))

import { useStepUp, type StepUpAnswer } from './StepUpFields'

let answered: StepUpAnswer | null = null

function Harness({ allowBackupCode }: { allowBackupCode?: boolean }) {
  const step = useStepUp('mfa_change', true, undefined, undefined, allowBackupCode)
  return (
    <div>
      {step.fields}
      <span data-testid="ready">{String(step.ready)}</span>
      <button type="button" onClick={async () => { answered = await step.answer() }}>go</button>
    </div>
  )
}

afterEach(() => { cleanup(); vi.clearAllMocks(); answered = null })

describe('the confirm step for changing a factor', () => {
  it('offers a backup code only where the route takes one, and never an SMS or email code', () => {
    render(<Harness />)
    expect(screen.queryByRole('radio', { name: 'Backup code' })).toBeNull()
    expect(screen.queryByRole('radio', { name: 'SMS or email' })).toBeNull()
    cleanup()
    render(<Harness allowBackupCode />)
    expect(screen.getByRole('radio', { name: 'Backup code' })).toBeTruthy()
    expect(screen.getByRole('radio', { name: 'Authenticator' })).toBeTruthy()
    expect(screen.queryByRole('radio', { name: 'SMS or email' })).toBeNull()
  })

  it('hands a typed backup code back as the answer and mints no proof', async () => {
    render(<Harness allowBackupCode />)
    fireEvent.click(screen.getByRole('radio', { name: 'Backup code' }))
    expect(screen.getByTestId('ready').textContent).toBe('false')
    fireEvent.change(screen.getByLabelText('Backup code', { selector: 'input' }), { target: { value: 'ABCD-EFGH' } })
    expect(screen.getByTestId('ready').textContent).toBe('true')
    fireEvent.click(screen.getByText('go'))
    await waitFor(() => expect(answered).toEqual({ code: 'ABCD-EFGH' }))
    expect(api.withTotp).not.toHaveBeenCalled()
    expect(api.withPasskey).not.toHaveBeenCalled()
  })

  it('still mints a proof with the authenticator app', async () => {
    render(<Harness allowBackupCode />)
    fireEvent.change(screen.getByLabelText('Authenticator code'), { target: { value: '123456' } })
    fireEvent.click(screen.getByText('go'))
    await waitFor(() => expect(answered).toEqual({ proof: 'spt_totp' }))
    expect(api.withTotp).toHaveBeenCalledWith('mfa_change', '123456', undefined)
  })

  it('forgets what was typed when the person switches method, so a code for one way is never sent as another', async () => {
    render(<Harness allowBackupCode />)
    fireEvent.change(screen.getByLabelText('Authenticator code'), { target: { value: '123456' } })
    expect(screen.getByTestId('ready').textContent).toBe('true')
    fireEvent.click(screen.getByRole('radio', { name: 'Backup code' }))
    expect(screen.getByTestId('ready').textContent).toBe('false')
    expect((screen.getByLabelText('Backup code', { selector: 'input' }) as HTMLInputElement).value).toBe('')
    fireEvent.change(screen.getByLabelText('Backup code', { selector: 'input' }), { target: { value: 'ABCD-EFGH' } })
    fireEvent.click(screen.getByRole('radio', { name: 'Authenticator' }))
    expect((screen.getByLabelText('Authenticator code') as HTMLInputElement).value).toBe('')
    expect(screen.getByTestId('ready').textContent).toBe('false')
  })
})
