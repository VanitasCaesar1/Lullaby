/**
 * `identify`: the first step of every sign-in. `POST /identify` says what the address can do, and the step routes from
 * the answer: a method of `sign-in`, the sign-up, or the organization's SSO (docs/designs/flows-and-contracts.md,
 * Appendix). The only step that survives a refresh, because it needs nothing but what the person types again.
 */
import { IdentifyStep } from '@/pages/auth/steps/IdentifyStep'
import { identifyAccount, newEmailNext, type IdentifyResponse } from '@/lib/api-helpers'
import { setBrandOrganization } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import type { SignInOptions } from '@/lib/sign-in-options'
import { beginSso, isEmailId, passkeyFinish } from './calls'
import { signInDefaults, TO_CHANGE_PASSWORD } from './shared'
import type { CallResult, FlowDefinition, Outcome, StepCall } from './types'

/** What `/identify`'s answer leads to: the routing outcome, or the words for an address with no way in. */
export function routeIdentify(res: IdentifyResponse, id: string, config: Pick<SignInOptions, 'showRegister'>): Outcome | { error: string } {
  if (res.status === 'sso' && res.sso) {
    // Only the organization's own sign-in: go there. Otherwise let the person choose.
    return res.methods.every((m) => m === 'sso') ? 'method:sso-redirect' : 'method:sso-choice'
  }
  if (res.status === 'new_user') {
    if (!res.is_email) return 'method:sms-code'
    const next = newEmailNext(res, config.showRegister)
    if (next === 'code') return 'method:sign-up-code'
    if (next === 'register') return 'method:sign-up-password'
    return { error: tr('ul.no_account_found_contact_your_administrator', "No account found. Contact your administrator.") }
  }
  // Prefer passkey, then password (email), then a code, then password (phone). Email accounts always list `email_otp`,
  // so without this order a code would be sent even for a person who has a password.
  const hasPassword = res.password_set === true || res.methods.includes('password')
  const emailLogin = res.is_email === true || id.includes('@')
  if (res.passkey_available && res.methods.includes('passkey')) return 'method:passkey'
  if (emailLogin && hasPassword) return 'method:password'
  if (res.methods.includes('otp') || res.methods.includes('email_otp')) return res.is_email ? 'method:email-code' : 'method:sms-code'
  if (hasPassword) return 'method:phone-password'
  return { error: tr('ul.no_login_methods_available_for_this', "This account has no way to sign in here. Contact your administrator.") }
}

type Input =
  | { identifier: string }
  | { choose: 'sso' | 'ldap' }
  | { passkey: { sessionId: string; credential: PublicKeyCredential } }

const identify: StepCall = async (ctx, raw, env) => {
  const input = raw as Input
  if ('choose' in input) return { outcome: input.choose === 'sso' ? 'method:sso-organization' : 'method:ldap' }
  // Passkey autofill: the browser made the assertion while the field was showing.
  if ('passkey' in input) return passkeyFinish(ctx, input.passkey.sessionId, input.passkey.credential)

  const id = input.identifier
  // The page can start an organization sign-in, so an address on an SSO domain may answer `sso`. No token at first:
  // the server asks for one only once this client has asked about many identifiers (`captcha_required`).
  const client = ctx.oauth.clientId || undefined
  const res = await identifyAccount<IdentifyResponse>(id, ['sso'], env.retry ? await env.captchaToken() : undefined, client)
  const routed = routeIdentify(res, id, env.config)
  if (typeof routed === 'object') throw new Error(routed.error)
  if (res.status === 'sso' && res.sso) {
    // The sign-in is the organization's now: its brand goes on the frame (docs: advanced/branding.md).
    setBrandOrganization(res.sso.org_slug)
    if (routed === 'method:sso-redirect') {
      const left = await beginSso(ctx.oauth, res.sso.org_slug, id, env)
      return { ...left, identifier: id, data: { identify: res, isEmail: isEmailId(id) } }
    }
  }
  const out: CallResult = {
    outcome: routed,
    identifier: id,
    data: {
      identify: res,
      isEmail: isEmailId(id),
      code: routed === 'method:sign-up-code' ? { requestId: '', passwordless: true } : undefined,
      signup: undefined,
    },
  }
  return out
}

export const identifyFlow: FlowDefinition = {
  id: 'identify',
  page: 'sign-in',
  start: 'identify/identifier',
  defaults: signInDefaults(TO_CHANGE_PASSWORD),
  steps: [
    {
      id: 'identify/identifier',
      component: IdentifyStep,
      call: identify,
      routes: ['POST /identify', 'POST /login/passkey/start', 'POST /login/passkey/finish', 'POST /sso/:org_slug/start'],
      captcha: true,
      resumable: true,
      lostState: { goTo: 'identify/identifier' },
      on: {
        'method:password': { end: 'continue', flow: 'sign-in', step: 'sign-in/password' },
        'method:phone-password': { end: 'continue', flow: 'sign-in', step: 'sign-in/phone-password' },
        'method:email-code': { end: 'continue', flow: 'sign-in', step: 'sign-in/email-code' },
        'method:sms-code': { end: 'continue', flow: 'sign-in', step: 'sign-in/sms-code' },
        'method:passkey': { end: 'continue', flow: 'sign-in', step: 'sign-in/passkey' },
        'method:ldap': { end: 'continue', flow: 'sign-in', step: 'sign-in/ldap' },
        'method:sso-choice': { end: 'continue', flow: 'sign-in', step: 'sign-in/sso-choice' },
        'method:sso-organization': { end: 'continue', flow: 'sign-in', step: 'sign-in/sso-organization' },
        'method:sso-redirect': { end: 'redirected' },
        'method:sign-up-code': { end: 'continue', flow: 'sign-up', step: 'sign-up/email-code' },
        'method:sign-up-password': { end: 'continue', flow: 'sign-up', step: 'sign-up/password' },
        sso_required: { end: 'redirected' },
      },
      exceptions: import.meta.env.PROD ? undefined : {
        'A wrong address': 'Stay; the step shows its own hint ("Did you mean ...?") and keeps the address.',
        'An address on an SSO domain': 'Only SSO: leaves for the organization at once. SSO and other methods: `sign-in/sso-choice`.',
        'Passkey autofill': 'Runs while the field shows; a passkey chosen there finishes the sign-in without a typed address.',
        'The security check': 'The call goes without a token first; the server asks for one only once this client has asked about many addresses.',
      },
    },
  ],
}

