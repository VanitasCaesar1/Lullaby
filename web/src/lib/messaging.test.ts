import { describe, expect, it } from 'vitest'
import {
  CHANGE_PURPOSE, clearedSecrets, deliveryLine, destination, formFromView, providerLabel, saveRequest, secretFields,
  secretLines, sender, sourceTag, testOutcome, testTargetProblem, validateForm,
} from './messaging'
import { emailView, smsView } from './messaging.fixtures'

const SID = 'AC0123456789abcdef0123456789abcdef'

describe('what the page shows', () => {
  it('says where each channel comes from', () => {
    expect(sourceTag(emailView()).label).toBe('Set in the console')
    expect(sourceTag(smsView()).label).toBe('From the environment')
    expect(sourceTag(smsView({ source: 'none', provider: null })).tone).toBe('warning')
    expect(sourceTag(emailView({ load_error: 'the saved secrets do not open' })).tone).toBe('error')
  })

  it('shows a key as set with its last four characters, never more', () => {
    expect(secretLines(emailView())).toEqual([{ label: 'API key', text: 'Set, ends in WXYZ' }])
    expect(secretLines(smsView())).toEqual([{ label: 'Auth token', text: 'Set in the environment' }])
  })

  it('shows the newer of the last success and the last failure', () => {
    expect(deliveryLine(emailView())?.tone).toBe('positive')
    const failing = emailView({ status: { provider: 'resend', last_success_at: '2026-11-26T09:00:00Z', last_failure_at: '2026-11-27T09:00:00Z', last_error_class: 'rejected', last_error: 'Resend returned 403 (validation_error)' } })
    expect(deliveryLine(failing)).toMatchObject({ tone: 'error' })
    expect(deliveryLine(failing)?.text).toContain('Resend returned 403')
    expect(deliveryLine(smsView())).toBeNull()
  })

  it('names the sender and where a provider sends', () => {
    expect(sender({ from_email: 'id@acme.example', from_name: 'Acme' })).toBe('Acme <id@acme.example>')
    expect(destination('smtp', { smtp_host: 'smtp.acme.example', smtp_port: 465, smtp_security: 'tls' })).toBe('smtp.acme.example:465, TLS')
    expect(destination('webhook', { webhook_url: 'https://hooks.acme.example/mail' })).toBe('hooks.acme.example/mail')
    expect(destination('twilio', { twilio_from: '+14155550100' })).toBe('From +14155550100')
    expect(providerLabel(null)).toBe('Off')
  })
})

describe('the provider form', () => {
  it('starts from the saved provider, never with a secret', () => {
    const f = formFromView(emailView())
    expect(f.provider).toBe('resend')
    expect(f.from_email).toBe('no-reply@acme.example')
    expect(f.secrets).toEqual({})
  })

  it('starts from the environment when nothing is saved', () => {
    const f = formFromView(smsView())
    expect(f.provider).toBe('twilio')
    expect(f.twilio_account_sid).toBe(SID)
    expect(f.twilio_sender).toBe('from')
  })

  it('keeps a saved key only for the same provider and destination', () => {
    const view = emailView()
    const f = formFromView(view)
    const [same] = secretFields(view, 'email', f)
    expect(same).toMatchObject({ keep: true, required: false })
    expect(same.hint).toContain('WXYZ')
    const [other] = secretFields(view, 'email', { ...f, provider: 'webhook', webhook_url: 'https://hooks.acme.example/in' })
    expect(other).toMatchObject({ keep: false, required: true })
    // A saved webhook moved to a new URL needs its secret again.
    const hook = emailView({ saved: { provider: 'webhook', settings: { from_email: 'id@acme.example', webhook_url: 'https://a.example/in' }, secrets: [{ name: 'webhook_secret', label: 'Signing secret', set: true, last4: 'abcd' }], updated_at: '2026-11-20T10:00:00Z', updated_by: null } })
    const moved = { ...formFromView(hook), webhook_url: 'https://b.example/in' }
    expect(secretFields(hook, 'email', moved)[0]).toMatchObject({ keep: false, required: true })
    expect(secretFields(hook, 'email', moved)[0].hint).toMatch(/isn't sent to a new address/)
  })

  it('refuses what the server would refuse', () => {
    const view = emailView({ saved: null, source: 'none', provider: null })
    const base = { ...formFromView(view), provider: 'webhook' as const, from_email: 'id@acme.example' }
    expect(validateForm(view, 'email', { ...base, from_email: 'nope' }, false)).toMatch(/sender address/)
    expect(validateForm(view, 'email', { ...base, webhook_url: 'http://hooks.acme.example/in' }, false)).toMatch(/https/)
    expect(validateForm(view, 'email', { ...base, webhook_url: 'https://hooks.acme.example/in?token=x' }, false)).toMatch(/query/)
    expect(validateForm(view, 'email', { ...base, webhook_url: 'http://127.0.0.1:8025/in', secrets: { webhook_secret: 'x'.repeat(32) } }, false)).toBeNull()
    expect(validateForm(view, 'email', { ...base, webhook_url: 'http://127.0.0.1:8025/in', secrets: { webhook_secret: 'x'.repeat(32) } }, true)).toMatch(/production/)
    expect(validateForm(view, 'email', { ...base, webhook_url: 'https://hooks.acme.example/in', secrets: { webhook_secret: 'short' } }, false)).toMatch(/32/)
    expect(validateForm(view, 'email', { ...base, webhook_url: 'https://hooks.acme.example/in' }, false)).toMatch(/signing secret/)

    const sms = smsView({ saved: null })
    const t = { ...formFromView(sms), secrets: { twilio_auth_token: 'tok_0123456789abcdef' } }
    expect(validateForm(sms, 'sms', t, false)).toBeNull()
    expect(validateForm(sms, 'sms', { ...t, twilio_account_sid: 'AC123' }, false)).toMatch(/account SID/)
    expect(validateForm(sms, 'sms', { ...t, twilio_from: '4155550100' }, false)).toMatch(/E\.164/)
    const smtp = { ...base, provider: 'smtp' as const, smtp_host: 'smtp.acme.example', smtp_port: '70000' }
    expect(validateForm(view, 'email', smtp, false)).toMatch(/port/)
    const refused = emailView({ providers: emailView().providers.map((p) => ({ ...p, allowed: p.id !== 'log' })) })
    expect(validateForm(refused, 'email', { ...base, provider: 'log' }, true)).toMatch(/production/)
  })

  it('sends only the chosen provider\'s fields and only the secrets typed, then forgets them', () => {
    const f = { ...formFromView(emailView()), smtp_host: 'left.over.example', secrets: { api_key: 're_new_0123456789', webhook_secret: '' } }
    const body = saveRequest('email', f)
    expect(body).toEqual({
      provider: 'resend',
      settings: { from_email: 'no-reply@acme.example', from_name: 'Acme Accounts' },
      secrets: { api_key: 're_new_0123456789' },
    })
    expect(saveRequest('email', { ...f, secrets: {} })).not.toHaveProperty('secrets')
    expect(JSON.stringify(clearedSecrets(f))).not.toContain('re_new')
    const twilio = { ...formFromView(smsView()), twilio_sender: 'service' as const, twilio_messaging_service_sid: ' MG0123456789abcdef0123456789abcdef ' }
    expect(saveRequest('sms', twilio).settings).toEqual({ twilio_account_sid: SID, twilio_messaging_service_sid: 'MG0123456789abcdef0123456789abcdef' })
  })

  it('asks for the console_messaging_change proof', () => {
    expect(CHANGE_PURPOSE).toBe('console_messaging_change')
  })
})

describe('the test send', () => {
  it('takes an address for email and an E.164 number for SMS', () => {
    expect(testTargetProblem('email', 'you@example.com')).toBeNull()
    expect(testTargetProblem('email', '+14155550100')).not.toBeNull()
    expect(testTargetProblem('sms', '+14155550100')).toBeNull()
    expect(testTargetProblem('sms', '4155550100')).not.toBeNull()
  })

  it('says what happened', () => {
    expect(testOutcome('email', 'you@example.com', { ok: true, provider: 'resend' })).toEqual({ tone: 'positive', text: 'Test email handed to Resend for you@example.com.' })
    expect(testOutcome('sms', '+1', { ok: false, provider: 'twilio', error_class: 'rejected', error: 'Twilio 400 (21211)' }).text).toBe('Test SMS not delivered: Twilio 400 (21211).')
  })
})
