/**
 * The server calls the flow definitions share. Each answers with a `CallResult`: the outcome the definition maps to
 * the next step, and what that step needs. They are the handlers that lived inside `UniversalLogin.tsx`
 * (`startSecondFactor`, `beginSso`, `triggerPasskeyLogin`, ...), moved here and reused, not rewritten.
 */
import { ApiError } from '@/lib/api'
import { apiPost, ssoRequiredSlug, startSso, type LoginResponse, type PasskeyLoginResponse } from '@/lib/api-helpers'
import { errorCode } from '@/lib/errors'
import { identifierOf } from '@/lib/identifier'
import { tr } from '@/lib/i18n'
import { beginSsoFlow, endSsoFlow, type OAuthParams } from '@/lib/oauth'
import { readReturnTo } from '@/lib/returnTo'
import { SSO_ERROR_CODES, ssoErrorText } from '@/lib/ssoErrors'
import {
  formatAssertionForServer, parsePublicKeyOptions, PASSKEY_SIGN_IN_SUPPORTS, serializeAssertionForServer,
} from '@/lib/webauthn'
import type { CallResult, FlowContext, FlowEnv } from './types'

export { forgotPasswordHref, identifierOf, isEmailId } from '@/lib/identifier'

/**
 * What a first-factor or second-factor answer still owes (§1.2): a new password, the second-factor challenge or its
 * enrolment, or the tokens. `afterBreach`: the new password is owed because the old one is in a known breach, which
 * `/login/mfa` says after the second factor.
 */
export function afterFactor(res: LoginResponse, method: 'password' | 'otp', afterBreach = false): CallResult {
  if (res.password_change_required && res.password_change_token) {
    return {
      outcome: 'password_change_required',
      tokens: { password_change: res.password_change_token },
      data: { passwordChange: { afterBreach } },
    }
  }
  if (res.requires_mfa && res.mfa_token) {
    if (res.enrollment_required) {
      return { outcome: 'enrollment_required', tokens: { mfa: res.mfa_token }, data: { enroll: { factors: [], view: 'pick' } } }
    }
    return { outcome: 'requires_mfa', tokens: { mfa: res.mfa_token }, data: { mfa: { methods: res.mfa_methods || ['totp'] } } }
  }
  if (res.access_token) {
    return {
      outcome: res.mfa_prompt ? 'mfa_prompt' : 'ok',
      tokens: { access: res.access_token, refresh: res.refresh_token ?? '' },
      data: { loginMethod: method },
    }
  }
  return { outcome: 'view:empty' }
}

/** The enrolment-only token of a refused phone-code sign-in (`sso_enroll:<43 base64url>`), or null. */
function ssoEnrolToken(err: unknown): string | null {
  const body = err instanceof ApiError && err.body && typeof err.body === 'object' ? (err.body as Record<string, unknown>) : {}
  const token = body.enroll_token
  return typeof token === 'string' && /^sso_enroll:[A-Za-z0-9_-]{16,128}$/.test(token) ? token : null
}

/**
 * A phone-code sign-in that SSO refuses may carry a token that adds a first factor: the factor is what proves the
 * account when the organization's sign-in links to it. That is forced enrolment that ends at the organization's
 * sign-in, not at a token.
 */
export async function withSsoEnrolment(run: () => Promise<CallResult>): Promise<CallResult> {
  try {
    return await run()
  } catch (err) {
    const slug = ssoRequiredSlug(err)
    const token = ssoEnrolToken(err)
    if (!slug || !token) throw err
    return { outcome: 'enrollment_required', tokens: { mfa: token }, data: { enroll: { factors: [], view: 'pick', sso: { slug } } } }
  }
}

/** What to tell the person when an SSO start was refused: the page's words for a public code, else the usual text. */
function ssoStartText(err: unknown): string {
  const code = errorCode(err)
  return code && SSO_ERROR_CODES.includes(code) ? ssoErrorText(code) : err instanceof Error ? err.message : tr('err.unknown', 'Something went wrong. Try again.')
}

/**
 * Leave for the organization's identity provider. The request is parked in this tab first, under the `flow_id` the
 * server hands back with the finished sign-in, so `/sign-in/sso` can complete it. `hint` is the address the person
 * typed; it travels in the body and reaches the IdP as a login hint.
 */
export async function beginSso(oauth: OAuthParams, slug: string, hint: string | undefined, env: FlowEnv): Promise<CallResult> {
  let url: string
  try {
    url = await startSso(slug, beginSsoFlow(oauth, readReturnTo()), hint)
  } catch (err) {
    endSsoFlow()
    throw new Error(ssoStartText(err))
  }
  env.leave(url)
  return { outcome: 'method:sso-redirect' }
}

/** Finish a passkey sign-in: the assertion the browser made. A rule may still owe the authenticator code. */
export async function passkeyFinish(ctx: FlowContext, sessionId: string, credential: PublicKeyCredential): Promise<CallResult> {
  const res = await apiPost<PasskeyLoginResponse | LoginResponse>('/login/passkey/finish', {
    session_id: sessionId,
    credential: serializeAssertionForServer(credential),
    client_id: ctx.oauth.clientId || undefined,
  })
  return afterFactor(res as LoginResponse, 'password')
}

/** Ask the browser for a passkey and sign in with it. Cancelling is not an error: the step offers to try again. */
export async function passkeyLogin(ctx: FlowContext): Promise<CallResult> {
  try {
    const begin = await apiPost<{ challenge: unknown; session_id: string }>(
      '/login/passkey/start', { identifier: identifierOf(ctx), supports: PASSKEY_SIGN_IN_SUPPORTS },
    )
    const opts = parsePublicKeyOptions(begin.challenge)
    const credential = (await navigator.credentials.get({ publicKey: { ...opts, userVerification: 'required' } })) as PublicKeyCredential
    return await passkeyFinish(ctx, begin.session_id, credential)
  } catch (err) {
    const name = (err as { name?: string })?.name
    if (name === 'NotAllowedError' || name === 'AbortError') return { outcome: 'view:cancelled' }
    throw err
  }
}

/** The second factor by passkey, with the challenge's token. */
export async function mfaPasskey(ctx: FlowContext): Promise<CallResult> {
  const token = ctx.tokens.mfa ?? ''
  const begin = await apiPost<{ challenge: unknown; session_id: string }>('/login/mfa/passkey/start', { mfa_token: token })
  const opts = parsePublicKeyOptions(begin.challenge)
  const credential = (await navigator.credentials.get({ publicKey: { ...opts, userVerification: 'required' } })) as PublicKeyCredential
  const res = await apiPost<LoginResponse>('/login/mfa/passkey/finish', {
    mfa_token: token,
    session_id: begin.session_id,
    credential: formatAssertionForServer(credential),
    client_id: ctx.oauth.clientId || undefined,
  })
  return afterFactor(res, 'password', true)
}

/** The refusals that end a second-factor challenge: expired, or burned by wrong answers. */
export const MFA_GONE = ['mfa_expired', 'mfa_attempts_exceeded'] as const

/** The password policy's refusal, one rule per line (the server joins the rules with ';'), or null for any other error. */
export function passwordPolicyText(err: unknown): string | null {
  if (errorCode(err) !== 'password_policy' || !(err instanceof Error)) return null
  return err.message.split(';').map((s) => s.trim()).filter(Boolean).join('\n')
}
