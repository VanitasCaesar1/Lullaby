import { afterEach, describe, expect, it, vi } from 'vitest'
import { loginWithPassword, verifyMfa } from './api-helpers'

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

describe('a breached password: the page says it can show the change step', () => {
  it('sends supports: password_change on the email password sign-in', async () => {
    const calls = stubFetch({ requires_mfa: true, mfa_token: 't' })
    await loginWithPassword('a@example.com', 'pw', true, 'web-app')
    expect(calls[0].url).toBe('/login')
    expect(calls[0].body.supports).toEqual(['password_change'])
  })
  it('sends it on the phone password sign-in too', async () => {
    const calls = stubFetch({ requires_mfa: true, mfa_token: 't' })
    await loginWithPassword('+919876543210', 'pw', false)
    expect(calls[0].url).toBe('/login/phone')
    expect(calls[0].body.supports).toEqual(['password_change'])
  })
  it('hands the change step, answered after the second factor, back to the page untouched', async () => {
    stubFetch({ password_change_required: true, password_change_token: 'tok' })
    const res = await verifyMfa('mfa', '123456', 'totp', 'web-app')
    expect(res.password_change_required).toBe(true)
    expect(res.password_change_token).toBe('tok')
    expect(res.access_token).toBeUndefined()
  })
})
