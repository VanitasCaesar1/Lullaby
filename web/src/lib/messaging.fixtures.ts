/** A `GET /admin/messaging` answer for tests and the screenshot mocks: email saved in the console, SMS from the environment. */
import type { ChannelView, MessagingView } from './messaging'

const emailSecrets = { resend: [{ name: 'api_key', label: 'API key', shows_last4: true }], smtp: [{ name: 'smtp_password', label: 'SMTP password', shows_last4: false }], webhook: [{ name: 'webhook_secret', label: 'Signing secret', shows_last4: true }], log: [] }
const smsSecrets = { twilio: [{ name: 'twilio_auth_token', label: 'Auth token', shows_last4: true }], webhook: [{ name: 'webhook_secret', label: 'Signing secret', shows_last4: true }], message_central: [{ name: 'message_central_password', label: 'Password', shows_last4: false }], log: [] }

export function emailView(over: Partial<ChannelView> = {}): ChannelView {
  return {
    channel: 'email',
    source: 'database',
    provider: 'resend',
    load_error: null,
    saved: {
      provider: 'resend',
      settings: { from_email: 'no-reply@acme.example', from_name: 'Acme Accounts' },
      secrets: [{ name: 'api_key', label: 'API key', set: true, last4: 'WXYZ', set_at: '2026-11-20T10:00:00Z' }],
      updated_at: '2026-11-20T10:00:00Z',
      updated_by: 'u1',
    },
    environment: { provider: 'smtp', settings: { from_email: 'id@acme.example', smtp_host: 'smtp.acme.example', smtp_port: 587, smtp_security: 'starttls' }, secrets: [{ name: 'smtp_password', set: true }] },
    status: { provider: 'resend', last_success_at: '2026-11-27T09:12:00Z', last_failure_at: '2026-11-26T18:40:00Z', last_error_class: 'rejected', last_error: 'Resend returned 403 (validation_error)' },
    providers: (['resend', 'smtp', 'webhook', 'log'] as const).map((id) => ({ id, secrets: emailSecrets[id], allowed: true })),
    ...over,
  }
}

export function smsView(over: Partial<ChannelView> = {}): ChannelView {
  return {
    channel: 'sms',
    source: 'environment',
    provider: 'twilio',
    load_error: null,
    saved: null,
    environment: { provider: 'twilio', settings: { twilio_account_sid: 'AC0123456789abcdef0123456789abcdef', twilio_from: '+14155550100' }, secrets: [{ name: 'twilio_auth_token', set: true }] },
    status: null,
    providers: (['twilio', 'webhook', 'message_central', 'log'] as const).map((id) => ({ id, secrets: smsSecrets[id], allowed: true })),
    ...over,
  }
}

export function messagingView(over: Partial<MessagingView> = {}): MessagingView {
  return {
    production: false,
    secrets_encrypted: true,
    email: emailView(),
    sms: smsView(),
    message_kinds: [
      { id: 'email_code', channel: 'email', name: 'Email code', description: 'A one-time code to sign in, sign up, confirm a sensitive change, recover an account or merge two accounts.' },
      { id: 'magic_link', channel: 'email', name: 'Sign-in link', description: 'A one-time link that signs in, or creates the account for a new address.' },
      { id: 'password_reset', channel: 'email', name: 'Password reset', description: 'A link to choose a new password, asked for by the person or sent by an administrator.' },
      { id: 'new_sign_in', channel: 'email', name: 'New sign-in alert', description: 'A sign-in from a device or place the account has not used before.' },
      { id: 'sms_code', channel: 'sms', name: 'SMS code', description: 'A one-time code to sign in, sign up, verify a phone number, reset a password, recover an account, confirm a sensitive change or delete an account.' },
    ],
    ...over,
  }
}
