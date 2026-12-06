import { afterEach, describe, expect, it, vi } from 'vitest'
import { newEmailNext, saveProfileName, sendOtp, verifyOtp } from './api-helpers'

function okJson(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
}

afterEach(() => vi.restoreAllMocks())

describe('passwordless sign-up on the hosted page', () => {
  it('sends an unknown email to the code when the client allows it, else to sign-up or nowhere', () => {
    expect(newEmailNext({ passwordless_sign_up: true }, false)).toBe('code')
    expect(newEmailNext({ passwordless_sign_up: true }, true)).toBe('code')
    expect(newEmailNext({}, true)).toBe('register')
    expect(newEmailNext({}, false)).toBe('none')
  })

  it('sends the OAuth client_id with the email code and its verification', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(okJson({ request_id: 'r1', message: 'sent' }))
      .mockResolvedValueOnce(okJson({
        user_id: 'u1', access_token: 'at', refresh_token: 'rt', token_type: 'Bearer', expires_in: 900,
        is_new_user: true, session_id: 's1',
      }))
    await sendOtp('new@example.com', true, undefined, 'example-web')
    const sent = JSON.parse(String(fetchMock.mock.calls[0][1]?.body))
    expect(fetchMock.mock.calls[0][0]).toBe('/email/otp/send')
    expect(sent).toMatchObject({ email: 'new@example.com', client_id: 'example-web' })

    const res = await verifyOtp('new@example.com', '123456', 'r1', true, 'example-web')
    const verified = JSON.parse(String(fetchMock.mock.calls[1][1]?.body))
    expect(verified).toMatchObject({ email: 'new@example.com', code: '123456', client_id: 'example-web' })
    expect(res).toMatchObject({ isNewUser: true, accessToken: 'at', refreshToken: 'rt' })
  })

  it('saves the new name with the sign-in access token', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response(null, { status: 204 }))
    await saveProfileName('at', 'Asha')
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/profile')
    expect(init?.method).toBe('PUT')
    expect((init?.headers as Record<string, string>).Authorization).toBe('Bearer at')
    expect(JSON.parse(String(init?.body))).toEqual({ name: 'Asha' })
  })
})
