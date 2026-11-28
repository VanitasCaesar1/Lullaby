// @vitest-environment jsdom
/**
 * The calls and transitions of the four flows that follow the sign-in (Phase 5, item 47): `recovery`, `consent`,
 * `device` and `org-setup`, and the pages that run them. The sign-in flows' own tests are in definitions.test.ts and
 * useFlow.test.tsx.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { BrowserRouter } from 'react-router'
import { ApiError } from '@/lib/api'
import { DEFAULT_SIGN_IN_OPTIONS } from '@/lib/sign-in-options'
import { newContext, nextFor, restoreFrom, historyState } from './engine'
import { FLOWS } from './index'
import type { FlowContext, FlowEnv, StepCall } from './types'

const h = vi.hoisted(() => ({
  apiPost: vi.fn(), startRecovery: vi.fn(), sendRecoveryCode: vi.fn(), requestPasswordReset: vi.fn(), initiatePhoneReset: vi.fn(),
  authedFetch: vi.fn(), loadBrand: vi.fn(), leaveForApp: vi.fn(),
  setup: { state: vi.fn(), open: vi.fn(), verify: vi.fn(), complete: vi.fn() },
}))
vi.mock('@/lib/api-helpers', async (original) => ({
  ...(await original<typeof import('@/lib/api-helpers')>()),
  apiPost: h.apiPost, startRecovery: h.startRecovery, sendRecoveryCode: h.sendRecoveryCode,
  requestPasswordReset: h.requestPasswordReset, initiatePhoneReset: h.initiatePhoneReset,
  fetchCaptchaConfig: () => Promise.resolve(null),
}))
vi.mock('@/lib/api', async (original) => ({ ...(await original<typeof import('@/lib/api')>()), authedFetch: h.authedFetch }))
vi.mock('@/lib/branding', async (original) => ({ ...(await original<typeof import('@/lib/branding')>()), loadBrand: h.loadBrand }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ loading: false, authenticated: true }, {}] }))
vi.mock('@/lib/oauth', async (original) => ({ ...(await original<typeof import('@/lib/oauth')>()), leaveForApp: h.leaveForApp }))
vi.mock('@/lib/api/setup', async (original) => ({ ...(await original<typeof import('@/lib/api/setup')>()), setupApi: { ...h.setup } }))
vi.mock('@/components/auth/SignInFrame', () => ({
  SignInFrame: ({ children, page, step }: { children: React.ReactNode; page?: string; step?: string }) => (
    <div data-lx-page={page}><div data-lx-part="card" data-lx-step={step}>{children}</div></div>
  ),
}))

import { SetupError } from '@/lib/api/setup'
import { PhonePasswordReset } from '@/pages/auth/PhonePasswordReset'
import { RecoverAccount } from '@/pages/auth/RecoverAccount'
import { DevicePage } from '@/pages/DevicePage'

const oauth = { clientId: 'app', redirectUri: 'https://app.example/cb' } as Parameters<typeof newContext>[0]
const leave = vi.fn()
const navigate = vi.fn()
const env = (over: Partial<FlowEnv> = {}): FlowEnv => ({ navigate, leave, captchaToken: async () => 'tok', retry: false, config: DEFAULT_SIGN_IN_OPTIONS, ...over })
const ctx = (data: FlowContext['data'] = {}, identifier?: string): FlowContext => ({ ...newContext(oauth, identifier), data })
const call = (stepId: string, c: FlowContext, input: unknown, e = env()) => {
  const step = Object.values(FLOWS).flatMap((f) => f.steps).find((s) => s.id === stepId)!
  return (step.call as StepCall)(c, input, e)
}
const enter = (stepId: string, c: FlowContext, e = env()) => {
  const step = Object.values(FLOWS).flatMap((f) => f.steps).find((s) => s.id === stepId)!
  return (step.enter as StepCall)(c, undefined, e)
}
const refusal = (status: number, code: string) => new ApiError(status, code, { error: code, message: 'English' })
const where = (flow: string, stepId: string, outcome: string) => {
  const f = FLOWS[flow]
  return nextFor(f, f.steps.find((s) => s.id === stepId)!, outcome)
}

beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, '', '/')
})
afterEach(() => cleanup())

describe('recovery: the emailed reset and the texted reset', () => {
  it('asks for the link with the security check\'s token and the app\'s client, and says the same for any address', async () => {
    h.requestPasswordReset.mockResolvedValue(undefined)
    const out = await call('recovery/email-request', ctx({}), { value: 'ada@example.com' })
    expect(h.requestPasswordReset).toHaveBeenCalledWith('ada@example.com', 'tok', 'app')
    expect(out).toMatchObject({ outcome: 'ok', identifier: 'ada@example.com' })
    expect(where('recovery', 'recovery/email-request', 'ok')).toEqual({ step: 'recovery/email-sent' })
  })

  it('sets the new password with the link\'s token, and ends at "Password changed"', async () => {
    h.apiPost.mockResolvedValue({})
    await call('recovery/email-password', ctx({ linkToken: 'tok123' }), { password: 'Fresh-Password-2!' })
    expect(h.apiPost).toHaveBeenCalledWith('/password/reset/tok123', { new_password: 'Fresh-Password-2!' })
    expect(where('recovery', 'recovery/email-password', 'ok')).toEqual({ step: 'recovery/email-done' })
  })

  it('texts a code, keeps it, and sends it with the new password', async () => {
    h.initiatePhoneReset.mockResolvedValue({ request_id: 'req1' })
    const sent = await call('recovery/phone-number', ctx({}), { value: '+14155550123' })
    expect(h.initiatePhoneReset).toHaveBeenCalledWith('+14155550123', 'tok', 'app')
    expect(sent).toMatchObject({ identifier: '+14155550123', data: { recovery: { requestId: 'req1' } } })

    const kept = await call('recovery/phone-code', ctx(sent.data, '+14155550123'), { value: '123456' })
    expect(h.apiPost).not.toHaveBeenCalled()
    expect(kept.data?.recovery).toMatchObject({ requestId: 'req1', code: '123456' })

    h.apiPost.mockResolvedValue({})
    await call('recovery/phone-password', ctx(kept.data, '+14155550123'), { password: 'Fresh-Password-2!' })
    expect(h.apiPost).toHaveBeenCalledWith('/reset-password/complete', { request_id: 'req1', phone: '+14155550123', otp: '123456', new_password: 'Fresh-Password-2!' })
    expect(where('recovery', 'recovery/phone-password', 'ok')).toEqual({ step: 'recovery/phone-done' })
  })
})

describe('recovery: the ladder', () => {
  const ladder = (recovery: NonNullable<FlowContext['data']['recovery']>) => ctx({ recovery }, 'ada@example.com')

  it('starts an attempt without a token, and with one on the retry the server asked for', async () => {
    h.startRecovery.mockResolvedValue({ attempt_id: 'att1' })
    const out = await call('recovery/identify', ctx({}), { value: 'ada@example.com' })
    expect(h.startRecovery).toHaveBeenLastCalledWith('ada@example.com', undefined, 'app')
    expect(out.data?.recovery).toEqual({ attemptId: 'att1', proven: [] })
    await call('recovery/identify', ctx({}), { value: 'ada@example.com' }, env({ retry: true }))
    expect(h.startRecovery).toHaveBeenLastCalledWith('ada@example.com', 'tok', 'app')
  })

  it('sends a code for a phone or an email way, and nothing for a backup code', async () => {
    h.sendRecoveryCode.mockResolvedValue(undefined)
    const out = await call('recovery/choose', ladder({ attemptId: 'att1' }), { value: 'email_code' })
    expect(h.sendRecoveryCode).toHaveBeenCalledWith('att1', 'email_code', 'tok', 'app')
    expect(out.data?.recovery?.rung).toBe('email_code')
    h.sendRecoveryCode.mockClear()
    const backup = await call('recovery/choose', ladder({ attemptId: 'att1' }), { value: 'backup_code' })
    expect(h.sendRecoveryCode).not.toHaveBeenCalled()
    expect(backup.data?.recovery?.rung).toBe('backup_code')
  })

  it('a code that proves one way asks for another; the last one gives the reset token', async () => {
    h.apiPost.mockResolvedValueOnce({ next: 'second' })
    const first = await call('recovery/code', ladder({ attemptId: 'att1', rung: 'phone_code', proven: [] }), { value: '123456' })
    expect(h.apiPost).toHaveBeenCalledWith('/recovery/verify', { attempt_id: 'att1', rung: 'phone_code', code: '123456' })
    expect(first.outcome).toBe('view:more')
    expect(first.data?.recovery?.proven).toEqual(['phone_code'])
    expect(where('recovery', 'recovery/code', 'view:more')).toEqual({ step: 'recovery/choose' })

    h.apiPost.mockResolvedValueOnce({ reset_token: 'rt1' })
    const last = await call('recovery/code', ladder({ attemptId: 'att1', rung: 'backup_code', proven: ['phone_code'] }), { value: 'abcd-efgh' })
    expect(last).toMatchObject({ outcome: 'ok', data: { recovery: { resetToken: 'rt1' } } })
    expect(where('recovery', 'recovery/code', 'ok')).toEqual({ step: 'recovery/password' })
  })

  it('a new code is a submit that sends and stays; a wrong code and an expired recovery have the recovery\'s words', async () => {
    h.sendRecoveryCode.mockResolvedValue(undefined)
    const again = await call('recovery/code', ladder({ attemptId: 'att1', rung: 'email_code' }), { resend: true })
    expect(h.sendRecoveryCode).toHaveBeenCalledWith('att1', 'email_code', 'tok', 'app')
    expect(again.outcome).toBe('view:resent')
    expect(where('recovery', 'recovery/code', 'view:resent')).toBeNull()

    // "Other ways" keeps the attempt and goes to the choice without calling the server.
    h.sendRecoveryCode.mockClear()
    const other = await call('recovery/code', ladder({ attemptId: 'att1', rung: 'email_code' }), { back: true })
    expect(other.outcome).toBe('view:other')
    expect(h.sendRecoveryCode).not.toHaveBeenCalled()
    expect(where('recovery', 'recovery/code', 'view:other')).toEqual({ step: 'recovery/choose' })

    h.apiPost.mockRejectedValueOnce(refusal(400, 'invalid_code'))
    await expect(call('recovery/code', ladder({ attemptId: 'att1', rung: 'email_code' }), { value: '000000' })).rejects.toThrow('After 5 tries, wait an hour.')
    h.apiPost.mockRejectedValueOnce(refusal(400, 'invalid_token'))
    await expect(call('recovery/password', ladder({ resetToken: 'old' }), { password: 'x' })).rejects.toThrow('This recovery has expired. Start again.')
  })

  it('finishing says what happened to the passkeys and the authenticator app, and when a held removal lands', async () => {
    h.apiPost.mockResolvedValue({ authenticator_removed: true, passkeys_removed: true, factor_removal_held: true, factor_removal_at: '2026-12-01T00:00:00Z' })
    const out = await call('recovery/password', ladder({ resetToken: 'rt1' }), { password: 'Fresh-Password-2!' })
    expect(h.apiPost).toHaveBeenCalledWith('/recovery/complete', { reset_token: 'rt1', new_password: 'Fresh-Password-2!' })
    expect(out.data?.recovery?.removal).toEqual({ authenticator: true, passkeys: true, at: '2026-12-01T00:00:00Z' })
  })

  it('"this was not me" posts the link\'s token and ends at "Recovery cancelled"', async () => {
    h.apiPost.mockResolvedValue({ cancelled: true })
    await call('recovery/cancel', ctx({ recovery: { cancelToken: 'abc' } }), undefined)
    expect(h.apiPost).toHaveBeenCalledWith('/recovery/hold/cancel', { token: 'abc' })
    expect(where('recovery', 'recovery/cancel', 'ok')).toEqual({ step: 'recovery/cancelled' })
  })

  it('a refresh or Back onto a step that lost its state starts the page\'s first step again, with the recovery\'s notice', () => {
    const at = (id: string) => historyState(FLOWS.recovery, FLOWS.recovery.steps.find((s) => s.id === id)!)
    for (const id of ['recovery/choose', 'recovery/code', 'recovery/password']) {
      const r = restoreFrom(at(id), FLOWS)
      expect(r.kind === 'lost' && r.to.step.id, id).toBe('recovery/identify')
      expect(r.kind === 'lost' && r.notice, id).toBe('recover.too_long_start_again')
    }
    const phone = restoreFrom(at('recovery/phone-password'), FLOWS)
    expect(phone.kind === 'lost' && phone.to.step.id).toBe('recovery/phone-number')
    // The reset link's page and the typed-in first steps survive a refresh.
    for (const id of ['recovery/email-password', 'recovery/identify', 'recovery/email-request', 'recovery/phone-number']) {
      expect(restoreFrom(at(id), FLOWS).kind, id).toBe('show')
    }
  })
})

describe('recovery: the pages', () => {
  const typeInto = (label: RegExp | string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
  const press = (name: RegExp | string) => fireEvent.click(screen.getByRole('button', { name }))

  it('the ladder: identify, choose a way, back to identify; a refresh on the way starts again with the notice', async () => {
    h.startRecovery.mockResolvedValue({ attempt_id: 'att1' })
    window.history.replaceState(null, '', '/recover?identifier=ada%40example.com')
    const { unmount } = render(<BrowserRouter><RecoverAccount /></BrowserRouter>)
    expect((screen.getByLabelText('Phone number or email') as HTMLInputElement).value).toBe('ada@example.com')
    press('Continue')
    await waitFor(() => expect(screen.getByRole('heading', { name: "How can we check it's you?" })).toBeTruthy())
    expect(document.querySelector('[data-lx-step]')?.getAttribute('data-lx-step')).toBe('recovery/choose')
    // Nothing the person typed or was sent is in the history entry.
    expect(window.history.state.usr).toEqual({ v: 1, flow: 'recovery', step: 'recovery/choose' })

    // A refresh: the page mounts again on the entry it left.
    unmount()
    render(<BrowserRouter><RecoverAccount /></BrowserRouter>)
    await waitFor(() => expect(screen.getByLabelText('Phone number or email')).toBeTruthy())
    expect(screen.getByText('That took too long. Start again.')).toBeTruthy()
  })

  it('the ladder refuses an empty identifier on the page without calling the server', () => {
    window.history.replaceState(null, '', '/recover')
    render(<BrowserRouter><RecoverAccount /></BrowserRouter>)
    press('Continue')
    expect(screen.getByRole('alert').textContent).toBe('Enter the phone number or email on your account')
    expect(h.startRecovery).not.toHaveBeenCalled()
  })

  it('the texted reset runs from the phone to the new password, and a mismatch is caught on the page', async () => {
    h.initiatePhoneReset.mockResolvedValue({ request_id: 'req1' })
    h.apiPost.mockResolvedValue({})
    window.history.replaceState(null, '', '/reset-password')
    render(<BrowserRouter><PhonePasswordReset /></BrowserRouter>)
    typeInto('Phone number', '+14155550123')
    press('Send code')
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Enter the code' })).toBeTruthy())
    expect(screen.getByText('We sent it to +14155550123.')).toBeTruthy()
    typeInto('6-digit verification code', '123')
    press('Continue')
    expect(screen.getByRole('alert').textContent).toBe('Enter the verification code')
    typeInto('6-digit verification code', '123456')
    press('Continue')
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Choose a new password' })).toBeTruthy())
    typeInto('New password', 'Fresh-Password-2!')
    typeInto('Confirm password', 'Something-else-1!')
    press('Reset password')
    expect(screen.getByRole('alert').textContent).toBe("Passwords don't match")
    expect(h.apiPost).not.toHaveBeenCalled()
    typeInto('Confirm password', 'Fresh-Password-2!')
    press('Reset password')
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Password changed' })).toBeTruthy())
    expect(h.apiPost).toHaveBeenCalledWith('/reset-password/complete', expect.objectContaining({ otp: '123456', request_id: 'req1' }))
  })
})

describe('consent', () => {
  it('loads the app\'s name and scopes, or says why it cannot', async () => {
    window.history.replaceState(null, '', '/authorize/consent?client_id=app&scope=openid%20email')
    h.loadBrand.mockResolvedValue({ clientId: 'app', name: 'Acme' })
    const ok = await enter('consent/load', ctx({ consentApp: { bearer: 'tkn' } }))
    expect(ok).toMatchObject({ outcome: 'ok', data: { consentApp: { bearer: 'tkn', name: 'Acme', scopes: ['openid', 'email'] } } })
    expect(where('consent', 'consent/load', 'ok')).toEqual({ step: 'consent/ask' })

    h.loadBrand.mockResolvedValue({ clientId: 'someone-else', name: 'Other' })
    expect((await enter('consent/load', ctx())).data?.consentApp?.error).toContain("Couldn't load this app's details")
    window.history.replaceState(null, '', '/authorize/consent')
    const none = await enter('consent/load', ctx())
    expect(none.outcome).toBe('view:error')
    expect(none.data?.consentApp?.error).toContain('This sign-in link is incomplete')
    expect(where('consent', 'consent/load', 'view:error')).toEqual({ step: 'consent/error' })
  })

  it('posts the answer with the app\'s own token as the bearer and no cookie, then leaves for the app', async () => {
    window.history.replaceState(null, '', '/authorize/consent?client_id=app&scope=openid&state=s1')
    const fetchMock = vi.fn().mockResolvedValue({ status: 200, json: async () => ({ redirect_uri: 'https://app.example/cb?code=c' }) })
    vi.stubGlobal('fetch', fetchMock)
    const out = await call('consent/ask', ctx({ consentApp: { bearer: 'tkn' } }), { allow: true })
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/authorize/consent')
    expect(init.credentials).toBe('omit')
    expect(init.headers.Authorization).toBe('Bearer tkn')
    expect(JSON.parse(init.body)).toMatchObject({ client_id: 'app', state: 's1', consent: 'allow' })
    expect(h.leaveForApp).toHaveBeenCalledWith('https://app.example/cb?code=c', 'app', navigate)
    expect(out.outcome).toBe('ok')
    expect(where('consent', 'consent/ask', 'ok')).toEqual({ end: 'redirected' })
    vi.unstubAllGlobals()
  })

  it('without the app\'s token the session cookie answers; a refused session goes to sign in with this request', async () => {
    window.history.replaceState(null, '', '/authorize/consent?client_id=app&scope=openid')
    h.authedFetch.mockResolvedValue({ status: 401, json: async () => ({}) })
    await call('consent/ask', ctx(), { allow: false })
    expect(h.authedFetch).toHaveBeenCalled()
    expect(leave).toHaveBeenCalledWith(expect.stringMatching(/^\/universal-login\?return_to=/))
    // The app's own token refused: the app's sign-in again, with the same query.
    leave.mockClear()
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ status: 401, json: async () => ({}) }))
    await call('consent/ask', ctx({ consentApp: { bearer: 'old' } }), { allow: true })
    expect(leave).toHaveBeenCalledWith('/universal-login?client_id=app&scope=openid')
    vi.unstubAllGlobals()
  })

  it('shows the server\'s words when it refuses the answer', async () => {
    window.history.replaceState(null, '', '/authorize/consent?client_id=app')
    h.authedFetch.mockResolvedValue({ status: 400, json: async () => ({ error_description: 'The request expired.' }) })
    await expect(call('consent/ask', ctx(), { allow: true })).rejects.toThrow('The request expired.')
    h.authedFetch.mockResolvedValue({ status: 500, json: async () => { throw new Error('not json') } })
    await expect(call('consent/ask', ctx(), { allow: true })).rejects.toThrow("Couldn't send your answer to the app")
  })

  it('goes back to loading when its state is lost, and shows the error screen\'s reload', () => {
    for (const id of ['consent/ask', 'consent/error']) {
      const r = restoreFrom(historyState(FLOWS.consent, FLOWS.consent.steps.find((s) => s.id === id)!), FLOWS)
      expect(r.kind === 'lost' && r.to.step.id).toBe('consent/load')
    }
  })
})

describe('device', () => {
  it('looks the code up and names the app; a code the server does not know shows its words', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ client_name: 'TV', scopes: ['openid'] }) })
    vi.stubGlobal('fetch', fetchMock)
    const out = await call('device/code', ctx(), { code: 'ABCD-1234' })
    expect(fetchMock.mock.calls[0][0]).toContain('/device/status?user_code=ABCD-1234')
    expect(out).toMatchObject({ outcome: 'ok', identifier: 'ABCD-1234', data: { deviceApp: { client_name: 'TV' } } })

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, json: async () => ({}) }))
    await expect(call('device/code', ctx(), { code: 'ZZZZ-ZZZZ' })).rejects.toThrow("Couldn't find that code")
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, json: async () => ({ error_description: 'That code has expired.' }) }))
    await expect(call('device/code', ctx(), { code: 'ZZZZ-ZZZZ' })).rejects.toThrow('That code has expired.')
    vi.unstubAllGlobals()
  })

  it('allow connects the device, deny tells it so, and a refused session signs in and comes back with the code', async () => {
    h.authedFetch.mockResolvedValue({ status: 200, ok: true })
    const allow = await call('device/approve', ctx({}, 'ABCD-1234'), { action: 'allow' })
    expect(JSON.parse(h.authedFetch.mock.calls[0][1].body)).toEqual({ user_code: 'ABCD-1234', action: 'allow' })
    expect(allow.outcome).toBe('ok')
    expect(where('device', 'device/approve', 'ok')).toEqual({ step: 'device/connected' })
    expect((await call('device/approve', ctx({}, 'ABCD-1234'), { action: 'deny' })).outcome).toBe('view:denied')
    expect(where('device', 'device/approve', 'view:denied')).toEqual({ step: 'device/denied' })

    h.authedFetch.mockResolvedValue({ status: 401, ok: false })
    await call('device/approve', ctx({}, 'ABCD-1234'), { action: 'allow' })
    expect(leave).toHaveBeenCalledWith('/universal-login?return_to=%2Fdevice%3Fcode%3DABCD-1234')

    h.authedFetch.mockResolvedValue({ status: 400, ok: false, json: async () => ({}) })
    await expect(call('device/approve', ctx({}, 'ABCD-1234'), { action: 'allow' })).rejects.toThrow("Couldn't connect your device")
  })

  it('a refresh after the code was entered goes back to the code step, which finds the code in the address again', async () => {
    const r = restoreFrom(historyState(FLOWS.device, FLOWS.device.steps.find((s) => s.id === 'device/approve')!), FLOWS)
    expect(r.kind === 'lost' && r.to.step.id).toBe('device/code')
    window.history.replaceState(null, '', '/device?code=abcd-1234')
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => ({ client_name: 'TV', scopes: [] }) }))
    h.authedFetch.mockResolvedValue({ status: 200, ok: true })
    render(<BrowserRouter><DevicePage /></BrowserRouter>)
    expect((screen.getByLabelText('Device code') as HTMLInputElement).value).toBe('ABCD-1234')
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(screen.getByText('Sign in to TV')).toBeTruthy())
    vi.unstubAllGlobals()
  })
})

describe('org-setup', () => {
  const state = (intents: string[]) => ({ org: { name: 'Acme' }, intents, domains: [] }) as never
  const setup = (intents: string[], token?: string) => ctx({ setup: { token, state: state(intents) } })

  it('opens the wizard at its first step with a session, or at the test step on the way back from the identity provider', async () => {
    h.setup.state.mockResolvedValue(state(['domain', 'sso']))
    window.history.replaceState(null, '', '/org-setup')
    expect((await enter('org-setup/open', ctx())).outcome).toBe('view:domain')
    h.setup.state.mockResolvedValue(state(['sso']))
    expect((await enter('org-setup/open', ctx())).outcome).toBe('view:connection')
    h.setup.state.mockResolvedValue(state([]))
    expect((await enter('org-setup/open', ctx())).outcome).toBe('view:finish')
    window.history.replaceState(null, '', '/org-setup/test')
    h.setup.state.mockResolvedValue(state(['domain', 'sso']))
    expect((await enter('org-setup/open', ctx())).outcome).toBe('view:test')
    expect(where('org-setup', 'org-setup/open', 'view:test')).toEqual({ step: 'org-setup/test' })
  })

  it('without a session it asks for the code when the link\'s token is in hand, and otherwise says the link does not work', async () => {
    h.setup.state.mockRejectedValue(new SetupError(401, 'setup_session_required', 'x'))
    expect((await enter('org-setup/open', ctx({ setup: { token: 'lsl_x' } }))).outcome).toBe('view:code')
    expect((await enter('org-setup/open', ctx())).outcome).toBe('view:gone')
    h.setup.state.mockRejectedValue(new SetupError(500, 'service_unavailable', 'x'))
    expect((await enter('org-setup/open', ctx({ setup: { token: 'lsl_x' } }))).outcome).toBe('view:gone')
    expect(where('org-setup', 'org-setup/open', 'view:gone')).toEqual({ step: 'org-setup/gone' })
  })

  it('sends the code and checks it, with the portal\'s words for a refusal', async () => {
    h.setup.open.mockResolvedValue({ request_id: 'r1', contact_masked: 'a***@acme.test' })
    const sent = await call('org-setup/code', ctx({ setup: { token: 'lsl_x' } }), { send: true })
    expect(h.setup.open).toHaveBeenCalledWith('lsl_x')
    expect(sent).toMatchObject({ outcome: 'view:sent', data: { setup: { token: 'lsl_x', sent: { requestId: 'r1', masked: 'a***@acme.test' } } } })

    h.setup.verify.mockResolvedValue({})
    h.setup.state.mockResolvedValue(state(['domain']))
    window.history.replaceState(null, '', '/org-setup')
    const done = await call('org-setup/code', ctx(sent.data), { verify: '123456' })
    expect(h.setup.verify).toHaveBeenCalledWith('lsl_x', 'r1', '123456')
    expect(done.outcome).toBe('view:domain')

    h.setup.verify.mockRejectedValue(new SetupError(400, 'setup_code_invalid', 'x'))
    await expect(call('org-setup/code', ctx(sent.data), { verify: '000000' })).rejects.toThrow("That code isn't right")
  })

  it('Back and Continue follow the order the link\'s intents allow, and finish ends the link', async () => {
    const all = setup(['domain', 'sso', 'scim'])
    const next = (id: string) => call(id, all, { go: 'next', state: state(['domain', 'sso', 'scim']) })
    expect((await next('org-setup/domain')).outcome).toBe('view:connection')
    expect((await next('org-setup/connection')).outcome).toBe('view:test')
    expect((await next('org-setup/submit')).outcome).toBe('view:directory')
    expect((await next('org-setup/directory')).outcome).toBe('view:finish')
    expect((await call('org-setup/connection', all, { go: 'prev', state: state(['domain', 'sso']) })).outcome).toBe('view:domain')
    expect((await call('org-setup/domain', all, { go: 'prev', state: state(['domain']) })).outcome).toBe('view:domain')

    h.setup.complete.mockResolvedValue({ completed: true })
    expect((await call('org-setup/finish', all, { finish: true })).outcome).toBe('ok')
    expect(where('org-setup', 'org-setup/finish', 'ok')).toEqual({ step: 'org-setup/done' })
    h.setup.complete.mockRejectedValue(new SetupError(401, 'setup_session_required', 'x'))
    await expect(call('org-setup/finish', all, { finish: true })).rejects.toThrow('Your session ended')
  })

  it('every step but the code is on the wide card, and every step after a refresh goes back to opening the portal', () => {
    for (const s of FLOWS['org-setup'].steps) {
      expect(!!s.wide, s.id).toBe(s.id !== 'org-setup/code')
      const r = restoreFrom(historyState(FLOWS['org-setup'], s), FLOWS)
      expect(r.kind === 'lost' && r.to.step.id, s.id).toBe('org-setup/open')
    }
  })
})
