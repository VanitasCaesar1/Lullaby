/**
 * `sign-in`: the methods a known account signs in with, after `identify` routed to one. Every step needs the
 * identifier or a short-lived token the page no longer has after a refresh, so none is resumable except the waiting
 * step; they all go back to identify with the notice (docs/designs/flows-and-contracts.md, Appendix).
 */
import { ChangePasswordStep } from '@/pages/auth/steps/ChangePasswordStep'
import { CodeStep } from '@/pages/auth/steps/CodeStep'
import { LdapStep } from '@/pages/auth/steps/LdapStep'
import { MagicLinkSentStep } from '@/pages/auth/steps/MagicLinkSentStep'
import { PasskeyStep } from '@/pages/auth/steps/PasskeyStep'
import { PasswordStep } from '@/pages/auth/steps/PasswordStep'
import { SsoChoiceStep } from '@/pages/auth/steps/SsoChoiceStep'
import { SsoOrganizationStep } from '@/pages/auth/steps/SsoOrganizationStep'
import {
  completePasswordChange, loginLdap, loginWithPassword, rememberOAuthState, sendMagicLink, sendOtp, verifyOtp,
} from '@/lib/api-helpers'
import { describeError, errorCode } from '@/lib/errors'
import { tr } from '@/lib/i18n'
import {
  afterFactor, beginSso, forgotPasswordHref, identifierOf, isEmailId, passkeyLogin, passwordPolicyText, withSsoEnrolment,
} from './calls'
import { LOST, signInDefaults } from './shared'
import type { FlowDefinition, StepCall, StepDefinition } from './types'

/** The other ways in, which any method step offers: they only route. */
type Via = { via: 'password' | 'code' | 'passkey' | 'magic-link' | 'backup' }
const via = (input: unknown): Via['via'] | null =>
  input && typeof input === 'object' && 'via' in input ? (input as Via).via : null

/** The routing outcome for "use a code instead" and "use password instead", by what the identifier is. */
function switchTo(method: 'password' | 'code' | 'passkey', id: string) {
  if (method === 'passkey') return 'method:passkey' as const
  if (method === 'password') return isEmailId(id) ? ('method:password' as const) : ('method:phone-password' as const)
  return isEmailId(id) ? ('method:email-code' as const) : ('method:sms-code' as const)
}

const METHODS = {
  'method:password': { step: 'sign-in/password' },
  'method:phone-password': { step: 'sign-in/phone-password' },
  'method:email-code': { step: 'sign-in/email-code' },
  'method:sms-code': { step: 'sign-in/sms-code' },
  'method:passkey': { step: 'sign-in/passkey' },
} as const

// ── Password ──
const password: StepCall = async (ctx, input, env) => {
  const id = identifierOf(ctx)
  const other = via(input)
  if (other === 'code' || other === 'passkey') return { outcome: switchTo(other, id) }
  try {
    const token = await env.captchaToken()
    const res = await loginWithPassword(id, (input as { password: string }).password, isEmailId(id), ctx.oauth.clientId, token)
    return afterFactor(res, 'password')
  } catch (err) {
    // The password is right but out of date: reset it where the reset pages live.
    if (errorCode(err) === 'password_expired') {
      env.leave(forgotPasswordHref(id))
      return { outcome: 'password_expired' }
    }
    if (errorCode(err) === 'no_password') throw new Error(tr('ul.this_account_uses_otp_login_only', "This account signs in with a code only."))
    throw err
  }
}

function passwordStep(id: 'sign-in/password' | 'sign-in/phone-password'): StepDefinition {
  const email = id === 'sign-in/password'
  return {
    id,
    component: PasswordStep,
    call: password,
    routes: [email ? 'POST /login' : 'POST /login/phone'],
    on: {
      'method:email-code': METHODS['method:email-code'],
      'method:sms-code': METHODS['method:sms-code'],
      'method:passkey': METHODS['method:passkey'],
      password_expired: { end: 'redirected' },
    },
    captcha: true,
    resumable: false,
    lostState: LOST,
    timers: { lockout: true },
    exceptions: import.meta.env.PROD ? undefined : {
      account_locked: 'Stay; "Account locked." with a countdown from `retry_after`; submit is off until it ends.',
      rate_limited: 'Stay; "Too many attempts." with a countdown from `retry_after`; submit is off until it ends.',
      password_expired: 'Leaves for the password reset page.',
    },
  }
}

// ── Code (email or SMS) ──
function codeStep(id: 'sign-in/email-code' | 'sign-in/sms-code'): StepDefinition {
  const email = id === 'sign-in/email-code'
  const send: StepCall = (ctx, _input, env) =>
    withSsoEnrolment(async () => {
      const token = await env.captchaToken()
      const res = await sendOtp(identifierOf(ctx), email, token, ctx.oauth.clientId || undefined)
      return { outcome: 'view:sent', data: { code: { requestId: res.request_id } } }
    })
  const call: StepCall = (ctx, input, env) =>
    withSsoEnrolment(async () => {
      const id = identifierOf(ctx)
      const other = via(input)
      if (other === 'password' || other === 'passkey') return { outcome: switchTo(other, id) }
      if (other === 'magic-link') {
        // The link opens in a new tab: the request is parked in this browser for that page to finish.
        rememberOAuthState(ctx.oauth)
        const token = await env.captchaToken()
        await sendMagicLink(id, ctx.oauth.clientId, token)
        return { outcome: 'method:magic-link-sent', data: { linkSent: true } }
      }
      const code = (input as { code: string }).code
      const res = await verifyOtp(id, code, ctx.data.code?.requestId ?? '', isEmailId(id), ctx.oauth.clientId)
      if (res.mfa) return afterFactor(res.mfa, 'otp')
      // The code just created the account: the name comes next, then the sign-in carries on.
      if (res.isNewUser) return { outcome: 'method:name', data: { newAccount: { accessToken: res.accessToken, refreshToken: res.refreshToken } } }
      return afterFactor({ access_token: res.accessToken, refresh_token: res.refreshToken }, 'otp')
    })
  return {
    id,
    component: CodeStep,
    enter: send,
    call,
    routes: email
      ? ['POST /email/otp/send', 'POST /email/otp/verify', 'POST /magic-link/send']
      : ['POST /otp/send', 'POST /phone/otp/verify'],
    on: {
      'method:password': METHODS['method:password'],
      'method:phone-password': METHODS['method:phone-password'],
      'method:passkey': METHODS['method:passkey'],
      'method:magic-link-sent': { step: 'sign-in/magic-link-sent' },
      'method:name': { end: 'continue', flow: 'sign-up', step: 'sign-up/name' },
    },
    captcha: true,
    resumable: false,
    lostState: LOST,
    timers: { resend: 30 },
    exceptions: import.meta.env.PROD ? undefined : {
      invalid_code: 'Stay; the code field is cleared and keeps focus.',
      code_expired: 'Stay; "Resend" asks for a new code.',
    },
  }
}

// ── Passkey ──
const passkey: StepCall = async (ctx, input) => {
  const other = via(input)
  if (other === 'code' || other === 'password') return { outcome: switchTo(other, identifierOf(ctx)) }
  return passkeyLogin(ctx)
}

// ── Organization SSO ──
const ssoChoice: StepCall = async (ctx, input, env) => {
  const id = identifierOf(ctx)
  const other = via(input)
  if (other === 'code' || other === 'password' || other === 'passkey') return { outcome: switchTo(other, id) }
  const sso = ctx.data.identify?.sso
  if (!sso) return { outcome: 'method:sso-organization' }
  return beginSso(ctx.oauth, sso.org_slug, id, env)
}
const ssoOrganization: StepCall = async (ctx, input, env) => {
  const slug = (input as { slug: string }).slug
  return beginSso(ctx.oauth, slug, isEmailId(identifierOf(ctx)) ? identifierOf(ctx) : undefined, env)
}

// ── Change a starting password ──
const changePassword: StepCall = async (ctx, input, env) => {
  const { newPassword } = input as { newPassword: string }
  try {
    await completePasswordChange(ctx.tokens.password_change ?? '', newPassword)
  } catch (err) {
    // The policy's rules come joined with ';': one per line. A spent token is `password_change_expired`.
    const policy = passwordPolicyText(err)
    if (policy) throw new Error(policy)
    throw err
  }
  // Changed. The server issued no tokens and ended every session: continue the sign-in with the new password, so the
  // second-factor rules apply as on any sign-in.
  const id = identifierOf(ctx)
  try {
    const token = await env.captchaToken()
    const res = await loginWithPassword(id, newPassword, isEmailId(id), ctx.oauth.clientId, token)
    const next = afterFactor(res, 'password')
    if (next.outcome !== 'view:empty') return { ...next, tokens: { ...next.tokens, password_change: undefined } }
    return {
      outcome: 'method:password',
      tokens: { password_change: undefined },
      notice: tr('ul.your_password_is_changed_sign_in', "Your password is changed. Sign in with your new password."),
    }
  } catch (err) {
    // The change stands; only the sign-in after it failed.
    return {
      outcome: 'method:password',
      tokens: { password_change: undefined },
      notice: `${tr('ul.password_changed', "Your password is changed.")} ${describeError(err)}`,
    }
  }
}

// ── Directory (LDAP) ──
const ldap: StepCall = async (ctx, input) => {
  const { login, password: secret } = input as { login: string; password: string }
  return afterFactor(await loginLdap(login, secret, ctx.oauth.clientId), 'password')
}

export const signInFlow: FlowDefinition = {
  id: 'sign-in',
  page: 'sign-in',
  start: 'sign-in/password',
  defaults: signInDefaults({ step: 'sign-in/change-password' }),
  steps: [
    passwordStep('sign-in/password'),
    passwordStep('sign-in/phone-password'),
    codeStep('sign-in/email-code'),
    codeStep('sign-in/sms-code'),
    {
      id: 'sign-in/passkey',
      component: PasskeyStep,
      enter: passkey,
      call: passkey,
      routes: ['POST /login/passkey/start', 'POST /login/passkey/finish'],
      on: {
        'method:email-code': METHODS['method:email-code'],
        'method:sms-code': METHODS['method:sms-code'],
        'method:password': METHODS['method:password'],
        'method:phone-password': METHODS['method:phone-password'],
        cancelled: { step: 'identify/identifier' },
      },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { 'The person cancels the browser prompt': 'Stay; "Try again" asks for the passkey again.' },
    },
    {
      id: 'sign-in/ldap',
      component: LdapStep,
      call: ldap,
      routes: ['POST /login/ldap'],
      on: {},
      resumable: false,
      lostState: LOST,
    },
    {
      id: 'sign-in/sso-choice',
      component: SsoChoiceStep,
      call: ssoChoice,
      routes: ['POST /sso/:org_slug/start'],
      on: { ...METHODS, 'method:sso-organization': { step: 'sign-in/sso-organization' }, 'method:sso-redirect': { end: 'redirected' } },
      resumable: false,
      lostState: LOST,
    },
    {
      id: 'sign-in/sso-organization',
      component: SsoOrganizationStep,
      call: ssoOrganization,
      routes: ['POST /sso/:org_slug/start'],
      on: { 'method:sso-redirect': { end: 'redirected' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { 'Today\'s `sso` step': 'The person types an organization\'s identifier.' },
    },
    {
      id: 'sign-in/change-password',
      component: ChangePasswordStep,
      call: changePassword,
      routes: ['POST /login/password-change', 'POST /login', 'POST /login/phone'],
      on: {
        'method:password': METHODS['method:password'],
        password_change_expired: { step: 'identify/identifier' },
      },
      captcha: true,
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : {
        password_change_expired: 'Lost state: back to identify with the error\'s text.',
        'After the change': 'Signs in with the new password at once, so the second-factor rules apply.',
      },
    },
    {
      id: 'sign-in/magic-link-sent',
      component: MagicLinkSentStep,
      // "Use a code instead": the code step sends a fresh code on arrival.
      call: async () => ({ outcome: 'method:email-code' }),
      routes: [],
      on: { 'method:email-code': METHODS['method:email-code'] },
      resumable: true,
      lostState: { goTo: 'identify/identifier' },
      exceptions: import.meta.env.PROD ? undefined : {
        'Refresh': 'Survives: the step needs no secret. The link itself was sent by `sign-in/email-code`.',
        'Resend': 'Back to the code step and ask again: the security check widget lives there.',
      },
    },
  ],
}
