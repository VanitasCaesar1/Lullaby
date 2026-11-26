import { afterEach, describe, expect, it, vi } from 'vitest'

// The server's passkey ceremonies require user verification (webauthn-rs: userVerification
// "required", and finish refuses an assertion without the UV bit). A client that asked the
// browser for "preferred" let a Mac passkey skip Touch ID or the password, and every step-up
// then failed with "The user verified bit is not set" (production, 5 Nov 2026).
const fetchMock = vi.fn()
vi.mock('@/lib/api', () => ({
  authedFetch: (...args: unknown[]) => fetchMock(...args),
  errorFromResponse: async () => new Error('request failed'),
}))

import { stepUpApi } from './console'

afterEach(() => {
  fetchMock.mockReset()
  vi.unstubAllGlobals()
})

describe('the step-up passkey prompt', () => {
  it('asks the browser for user verification as required, never preferred', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ challenge_id: 'ch1', challenge: { publicKey: { challenge: 'AAAA', allowCredentials: [] } } })),
    )
    const get = vi.fn().mockResolvedValue(null)
    vi.stubGlobal('navigator', { credentials: { get } })

    await expect(stepUpApi.withPasskey('passkey_change')).rejects.toThrow('The passkey prompt was closed.')

    expect(get).toHaveBeenCalledTimes(1)
    expect(get.mock.calls[0][0].publicKey.userVerification).toBe('required')
  })
})
