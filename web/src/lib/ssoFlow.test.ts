import { describe, expect, it } from 'vitest'

import { ApiError } from './api'
import { redirectIfSsoRequired, ssoLoginUrl, ssoRequiredSlug } from './api-helpers'
import {
  beginSsoFlow, endSsoFlow, getOAuthParams, newFlowId, oauthToSearch, readSsoFlow, SSO_FLOW_TTL_MS,
  type FlowStore, type OAuthParams,
} from './oauth'
import { parseSsoHash } from './ssoErrors'

/** A `Storage` stand-in: this suite runs without a DOM. */
function memoryStore(): FlowStore & { raw: Map<string, string> } {
  const raw = new Map<string, string>()
  return {
    raw,
    getItem: (k) => raw.get(k) ?? null,
    setItem: (k, v) => { raw.set(k, String(v)) },
    removeItem: (k) => { raw.delete(k) },
  }
}

const APP: OAuthParams = {
  clientId: 'acme-web',
  redirectUri: 'https://app.example.test/auth/callback',
  state: 'st&te=1 2',
  codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  codeChallengeMethod: 'S256',
  scope: 'openid profile email',
  responseType: 'code',
  loginHint: 'asha.rao@corp.example',
  screenHint: 'sign-up',
  prompt: 'login',
  nonce: 'n-0S6_WzA2Mj',
}

const sso403 = (body: Record<string, unknown>) => new ApiError(403, 'sso_required', { error: 'sso_required', ...body })

describe('OAuth parameters survive the hop through the IdP', () => {
  it('turns into a query string and back without losing or changing a field, except the login hint', () => {
    expect(getOAuthParams(`?${oauthToSearch(APP)}`)).toEqual({ ...APP, loginHint: '' })
    expect(oauthToSearch(APP)).not.toContain('login_hint')
    expect(oauthToSearch(APP)).not.toContain('asha.rao')
  })

  it('keeps screen_hint=sign-up and drops any other value', () => {
    expect(getOAuthParams('?screen_hint=sign-up').screenHint).toBe('sign-up')
    expect(getOAuthParams('?screen_hint=sign-in').screenHint).toBe('')
    expect(getOAuthParams('?screen_hint=signup').screenHint).toBe('')
  })

  it('is parked under a flow id and read back whole', () => {
    const store = memoryStore()
    const flowId = beginSsoFlow(APP, '/account/security', store, 1_000)
    expect(flowId).toMatch(/^[A-Za-z0-9_-]{32}$/)
    // The parked copy carries no login hint: nothing stored holds the address.
    expect(store.raw.get('lullaby_sso_flow')).not.toContain('asha.rao')
    expect(readSsoFlow(store, 2_000)).toEqual({ flowId, oauth: { ...APP, loginHint: '' }, returnTo: '/account/security' })
    // Reading does not use it up: the page reads, finishes, then ends it.
    expect(readSsoFlow(store, 3_000)?.flowId).toBe(flowId)
    endSsoFlow(store)
    expect(readSsoFlow(store, 3_000)).toBeNull()
  })

  it('parks a sign-in with no OAuth request as one to the account pages', () => {
    const store = memoryStore()
    const flowId = beginSsoFlow(getOAuthParams(''), null, store, 1_000)
    expect(readSsoFlow(store, 1_001)).toEqual({ flowId, oauth: null, returnTo: null })
    // A half request (no redirect URI) is not an OAuth request either.
    beginSsoFlow({ ...APP, redirectUri: '' }, null, store, 1_000)
    expect(readSsoFlow(store, 1_001)?.oauth).toBeNull()
  })

  it('forgets a flow after ten minutes, and one that is not ours', () => {
    const store = memoryStore()
    beginSsoFlow(APP, null, store, 1_000)
    expect(readSsoFlow(store, 1_000 + SSO_FLOW_TTL_MS)).not.toBeNull()
    expect(readSsoFlow(store, 1_001 + SSO_FLOW_TTL_MS)).toBeNull()
    expect(store.raw.size).toBe(0)

    for (const junk of ['not json', '{}', JSON.stringify({ at: 1_000, flowId: 'short', oauth: null })]) {
      store.setItem('lullaby_sso_flow', junk)
      expect(readSsoFlow(store, 1_001), junk).toBeNull()
    }
  })

  it('makes a flow id the server accepts, a new one each time', () => {
    const a = newFlowId()
    expect(a).toMatch(/^[A-Za-z0-9_-]{32}$/)
    expect(newFlowId()).not.toBe(a)
  })
})

describe('ssoLoginUrl', () => {
  it('carries the flow id and nothing the server would ignore', () => {
    const err = sso403({ org_slug: 'acme-corp', sso_url: '/sso/acme-corp/login' })
    const flowId = newFlowId()
    expect(ssoLoginUrl(err, flowId)).toBe(`/sso/acme-corp/login?flow_id=${flowId}`)
    const url = new URL(ssoLoginUrl(err, flowId) ?? '', 'https://id.example')
    expect([...url.searchParams.keys()]).toEqual(['flow_id'])
    expect(ssoLoginUrl(err)).toBe('/sso/acme-corp/login')
  })

  it('is built from the slug alone and is not an SSO redirect for any other error', () => {
    const crafted = sso403({ org_slug: 'acme', sso_url: 'https://evil.example/steal' })
    expect(ssoLoginUrl(crafted, 'f'.repeat(32))).toBe(`/sso/acme/login?flow_id=${'f'.repeat(32)}`)
    for (const slug of ['', '../x', 'a/b', '-x', 'a b', 5, null]) {
      expect(ssoLoginUrl(sso403({ org_slug: slug })), String(slug)).toBeNull()
    }
    expect(ssoLoginUrl(new ApiError(401, 'sso_required', { error: 'sso_required', org_slug: 'acme' }))).toBeNull()
    expect(ssoLoginUrl(new ApiError(403, 'nope', { error: 'forbidden', org_slug: 'acme' }))).toBeNull()
    expect(ssoLoginUrl(new Error('sso_required'))).toBeNull()
    expect(ssoRequiredSlug(crafted)).toBe('acme')
  })

  it('does nothing, and parks nothing, for an error that is not the refusal', () => {
    expect(redirectIfSsoRequired(new ApiError(500, 'boom'), APP)).toBe(false)
  })
})

describe('parseSsoHash', () => {
  const SECRET = 'q3Zx8n2Lr0VbYw7TcHk5mDa9sFgJpE4uNiO6ReAtXyU'

  it('reads the three things the server puts in the fragment', () => {
    expect(parseSsoHash(`#h=${SECRET}`)).toEqual({ kind: 'handoff', secret: SECRET })
    expect(parseSsoHash(`#p=${SECRET}`)).toEqual({ kind: 'proof', secret: SECRET })
    expect(parseSsoHash('#e=sso_domain_not_allowed')).toEqual({ kind: 'error', code: 'sso_domain_not_allowed' })
  })

  it('lets an error win, and treats anything malformed as nothing', () => {
    expect(parseSsoHash(`#e=sso_busy&h=${SECRET}`)).toEqual({ kind: 'error', code: 'sso_busy' })
    for (const hash of ['', '#', '#h=', '#h=short', '#h=<script>alert(1)</script>', `#h=${'a'.repeat(129)}`, '#x=1', '#e=Not-A-Code']) {
      expect(parseSsoHash(hash), hash).toEqual({ kind: 'none' })
    }
  })
})
