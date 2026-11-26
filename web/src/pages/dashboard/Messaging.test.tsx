// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { emailView, messagingView } from '@/lib/messaging.fixtures'

const api = vi.hoisted(() => ({ getMessaging: vi.fn(), saveMessaging: vi.fn(), resetMessaging: vi.fn(), testMessaging: vi.fn() }))

vi.mock('@/lib/api-helpers', async (original) => ({ ...(await original<object>()), ...api }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: () => ({ ready: true, collect: async () => 'proof-1', answer: async () => ({ proof: 'proof-1' }), fields: null }),
}))

import Messaging from './Messaging'

afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('Email and SMS', () => {
  it('shows each channel\'s provider, where it comes from, its key hint and the messages', async () => {
    api.getMessaging.mockResolvedValue(messagingView())
    render(<Messaging />)
    expect(await screen.findByText('Resend')).toBeTruthy()
    expect(screen.getByText('Set in the console')).toBeTruthy()
    expect(screen.getByText('From the environment')).toBeTruthy()
    expect(screen.getByText('Acme Accounts <no-reply@acme.example>')).toBeTruthy()
    expect(screen.getByText('Set, ends in WXYZ')).toBeTruthy()
    expect(screen.getByText('SMS code')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Use the environment instead' })).toBeTruthy()
  })

  it('says when a saved provider cannot be used', async () => {
    api.getMessaging.mockResolvedValue(messagingView({ email: emailView({ source: 'environment', provider: 'smtp', load_error: 'the saved secrets do not open with the configured master keys' }) }))
    render(<Messaging />)
    expect(await screen.findByText(/The provider saved here is not in use/)).toBeTruthy()
  })

  it('saves a new key with a proof and clears it from the form', async () => {
    api.getMessaging.mockResolvedValue(messagingView())
    api.saveMessaging.mockResolvedValue(emailView())
    render(<Messaging />)
    await screen.findByText('Resend')
    fireEvent.click(screen.getByRole('button', { name: 'Change the email provider' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('API key'), { target: { value: 're_new_0123456789' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.saveMessaging).toHaveBeenCalled())
    expect(api.saveMessaging).toHaveBeenCalledWith('email', {
      provider: 'resend',
      settings: { from_email: 'no-reply@acme.example', from_name: 'Acme Accounts' },
      secrets: { api_key: 're_new_0123456789' },
    }, 'proof-1')
    expect(await screen.findByText('Email now goes through Resend.')).toBeTruthy()
    expect(document.body.innerHTML).not.toContain('re_new_0123456789')
  })

  it('does not send a form the server would refuse', async () => {
    api.getMessaging.mockResolvedValue(messagingView())
    render(<Messaging />)
    await screen.findByText('Resend')
    fireEvent.click(screen.getByRole('button', { name: 'Change the email provider' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('Sender address'), { target: { value: 'id@acme' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByText('Enter a valid sender address.')).toBeTruthy()
    expect(api.saveMessaging).not.toHaveBeenCalled()
  })

  it('sends a test and reports the provider\'s answer', async () => {
    api.getMessaging.mockResolvedValue(messagingView())
    api.testMessaging.mockResolvedValue({ ok: false, provider: 'twilio', error_class: 'rejected', error: 'Twilio 400 (21211)' })
    render(<Messaging />)
    await screen.findByText('Resend')
    fireEvent.click(screen.getByRole('button', { name: 'Send a test SMS' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('Send to'), { target: { value: '+14155550100' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Send test' }))
    await waitFor(() => expect(api.testMessaging).toHaveBeenCalledWith('sms', '+14155550100'))
    expect(await screen.findByText('Test SMS not delivered: Twilio 400 (21211).')).toBeTruthy()
  })
})
