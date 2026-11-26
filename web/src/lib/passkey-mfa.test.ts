import { afterEach, describe, expect, it, vi } from 'vitest'
import { PASSKEY_SIGN_IN_SUPPORTS, startConditionalMediation } from './webauthn'

afterEach(() => vi.unstubAllGlobals())

describe('a passkey sign-in says it can answer the authenticator-code step', () => {
  it('the page opts in with supports: mfa', () => {
    expect(PASSKEY_SIGN_IN_SUPPORTS).toEqual(['mfa'])
  })

  it('the autofill start sends it with the discoverable request', async () => {
    vi.stubGlobal('window', { PublicKeyCredential: {} })
    vi.stubGlobal('PublicKeyCredential', { isConditionalMediationAvailable: async () => true })
    const posts: { path: string; body: unknown }[] = []
    const apiPost = async <T,>(path: string, body: unknown): Promise<T> => {
      posts.push({ path, body })
      throw new Error('stop after the start request')
    }
    await startConditionalMediation(apiPost, async () => {})
    expect(posts).toEqual([{ path: '/login/passkey/start', body: { supports: ['mfa'] } }])
  })
})
