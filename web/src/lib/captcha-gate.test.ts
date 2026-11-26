import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from './api'
import {
  identifyAccount, initiatePhoneReset, isCaptchaRequired, requestPasswordReset, sendRecoveryCode, startRecovery,
} from './api-helpers'
import { CAPTCHA_PENDING, runWithCaptcha } from './captcha-gate'

/** Stubs `fetch` and returns what each call sent. */
function stubFetch(reply: unknown = {}) {
  const calls: { url: string; body: Record<string, unknown> }[] = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, body: JSON.parse(String(init.body)) })
    return new Response(JSON.stringify(reply), { status: 200 })
  }))
  return calls
}

afterEach(() => vi.unstubAllGlobals())

describe('the gated start requests carry the token and the client id', () => {
  it('password reset by email sends captcha_token', async () => {
    const calls = stubFetch()
    await requestPasswordReset('a@example.com', 'tok', 'web-app')
    expect(calls[0]).toEqual({
      url: '/password/reset/request',
      body: { email: 'a@example.com', captcha_token: 'tok', client_id: 'web-app' },
    })
  })
  it('password reset by phone sends captcha_token', async () => {
    const calls = stubFetch({ request_id: 'r' })
    await initiatePhoneReset('+919876543210', 'tok')
    expect(calls[0].url).toBe('/reset-password/initiate')
    expect(calls[0].body.captcha_token).toBe('tok')
    expect(calls[0].body.phone).toBe('+919876543210')
  })
  it('recovery send sends captcha_token, and initiate sends it when asked', async () => {
    const calls = stubFetch({ attempt_id: 'a' })
    await sendRecoveryCode('att', 'phone_code', 'tok')
    await startRecovery('a@example.com', 'tok')
    expect(calls[0].url).toBe('/recovery/send')
    expect(calls[0].body).toMatchObject({ attempt_id: 'att', rung: 'phone_code', captcha_token: 'tok' })
    expect(calls[1].url).toBe('/recovery/initiate')
    expect(calls[1].body.captcha_token).toBe('tok')
  })
  it('identify sends captcha_token on the retry', async () => {
    const calls = stubFetch({ status: 'new_user' })
    await identifyAccount('a@example.com', ['sso'], 'tok')
    expect(calls[0].url).toBe('/identify')
    expect(calls[0].body).toMatchObject({ identifier: 'a@example.com', supports: ['sso'], captcha_token: 'tok' })
  })
  it('leaves the fields out when there is no token, so old servers and provider none see no change', async () => {
    const calls = stubFetch()
    await requestPasswordReset('a@example.com')
    await sendRecoveryCode('att', 'email_code')
    expect(calls[0].body).toEqual({ email: 'a@example.com' })
    expect(calls[1].body).toEqual({ attempt_id: 'att', rung: 'email_code' })
  })
})

describe('captcha_required', () => {
  it('is recognised by its code, not by any 403', () => {
    expect(isCaptchaRequired(new ApiError(403, 'captcha_required', { error: 'captcha_required' }))).toBe(true)
    expect(isCaptchaRequired(new ApiError(403, 'captcha_failed', { error: 'captcha_failed' }))).toBe(false)
    expect(isCaptchaRequired(new ApiError(401, 'x', { error: 'captcha_required' }))).toBe(false)
    expect(isCaptchaRequired(new Error('captcha_required'))).toBe(false)
  })
})

describe('runWithCaptcha', () => {
  it('sends no token when the provider is off', async () => {
    const reset = vi.fn()
    const call = vi.fn(async (t?: string) => t)
    expect(await runWithCaptcha({ enabled: false, tokenRef: { current: 'ignored' }, reset }, call)).toBeUndefined()
    expect(reset).not.toHaveBeenCalled()
  })
  it('spends the token once and resets the widget, win or lose', async () => {
    const reset = vi.fn()
    const tokenRef = { current: 'tok' }
    expect(await runWithCaptcha({ enabled: true, tokenRef, reset }, async (t) => t)).toBe('tok')
    expect(tokenRef.current).toBe('')
    expect(reset).toHaveBeenCalledTimes(1)
    tokenRef.current = 'tok2'
    await expect(runWithCaptcha({ enabled: true, tokenRef, reset }, async () => { throw new Error('boom') })).rejects.toThrow('boom')
    expect(reset).toHaveBeenCalledTimes(2)
  })
  it('does not call while the widget has no token', async () => {
    const call = vi.fn()
    await expect(runWithCaptcha({ enabled: true, tokenRef: { current: '' }, reset: vi.fn() }, call)).rejects.toThrow(CAPTCHA_PENDING)
    expect(call).not.toHaveBeenCalled()
  })
})
