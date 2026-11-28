/**
 * `sign-up`: a new account, code first. The account exists only after the code sent to the address is entered, so
 * nobody can open an account under someone else's email (`POST /register` is closed).
 *
 * Two ways in, by what the app allows (`passwordless_sign_up` of `/identify`):
 * - with a password: `sign-up/password` collects the name and password and asks for the code (`/register/email/start`),
 *   `sign-up/email-code` takes the code and finishes (`/register/email/verify`, `/password`, `/complete`, in order);
 * - passwordless: `sign-up/email-code` sends the code (`/email/otp/send`) and verifies it; an account the code just
 *   created is asked for a name once, in `sign-up/name`.
 * This is today's order (the password before the code), not the Appendix's table, which lists the steps by the routes
 * they use; the pages' behaviour is kept.
 */
import { CodeStep } from '@/pages/auth/steps/CodeStep'
import { NameStep } from '@/pages/auth/steps/NameStep'
import { SignUpPasswordStep } from '@/pages/auth/steps/SignUpPasswordStep'
import { finishEmailSignup, saveProfileName, sendOtp, startEmailSignup, verifyOtp } from '@/lib/api-helpers'
import { tr } from '@/lib/i18n'
import { afterFactor, identifierOf, passwordPolicyText } from './calls'
import { LOST, signInDefaults, TO_CHANGE_PASSWORD } from './shared'
import type { FlowDefinition, StepCall } from './types'

const startSignUp: StepCall = async (ctx, input, env) => {
  const { name, password } = input as { name?: string; password: string }
  try {
    const token = await env.captchaToken()
    const started = await startEmailSignup(identifierOf(ctx), token, ctx.oauth.clientId)
    return {
      outcome: 'ok',
      tokens: { signup: started.signup_token },
      data: { code: { requestId: started.request_id, signupToken: started.signup_token }, signup: { name: name || undefined, password } },
    }
  } catch (err) {
    const policy = passwordPolicyText(err)
    if (policy) throw new Error(policy)
    throw err
  }
}

/** Arriving after the password: the code is already sent. Asking again, or a passwordless sign-up: send it. */
const sendSignUpCode: StepCall = async (ctx, input, env) => {
  const resend = (input as { resend?: boolean } | undefined)?.resend === true
  const id = identifierOf(ctx)
  const signupToken = ctx.data.code?.signupToken
  if (signupToken && !resend) return { outcome: 'view:sent' }
  const token = await env.captchaToken()
  if (signupToken) {
    // A sign-up's code comes from its own start; a new start sends a new code.
    const started = await startEmailSignup(id, token, ctx.oauth.clientId)
    return {
      outcome: 'view:sent',
      tokens: { signup: started.signup_token },
      data: { code: { requestId: started.request_id, signupToken: started.signup_token } },
    }
  }
  const res = await sendOtp(id, true, token, ctx.oauth.clientId || undefined)
  return { outcome: 'view:sent', data: { code: { requestId: res.request_id, passwordless: true } } }
}

const verifySignUpCode: StepCall = async (ctx, input) => {
  const code = (input as { code: string }).code
  const id = identifierOf(ctx)
  const signupToken = ctx.data.code?.signupToken
  if (signupToken) {
    const done = await finishEmailSignup(signupToken, code, ctx.data.signup?.password ?? '', ctx.data.signup?.name, ctx.oauth.clientId)
    // The account exists; a required second factor comes before any token.
    if (!done.requires_mfa && !done.access_token) throw new Error(tr('err.unknown', "Something went wrong. Try again."))
    const next = afterFactor(done, 'otp')
    return { ...next, tokens: { signup: undefined, ...next.tokens }, data: { ...next.data, signup: undefined } }
  }
  const res = await verifyOtp(id, code, ctx.data.code?.requestId ?? '', true, ctx.oauth.clientId)
  if (res.mfa) return afterFactor(res.mfa, 'otp')
  if (res.isNewUser) return { outcome: 'method:name', data: { newAccount: { accessToken: res.accessToken, refreshToken: res.refreshToken } } }
  return afterFactor({ access_token: res.accessToken, refresh_token: res.refreshToken }, 'otp')
}

/** Save the new account's name, then finish the sign-in it started. */
const saveName: StepCall = async (ctx, input) => {
  const account = ctx.data.newAccount
  if (!account) throw new Error(tr('err.unknown', "Something went wrong. Try again."))
  await saveProfileName(account.accessToken, (input as { name: string }).name)
  return {
    outcome: 'ok',
    tokens: { access: account.accessToken, refresh: account.refreshToken },
    data: { loginMethod: 'otp', newAccount: undefined },
  }
}

export const signUpFlow: FlowDefinition = {
  id: 'sign-up',
  page: 'sign-up',
  start: 'sign-up/email-code',
  defaults: signInDefaults(TO_CHANGE_PASSWORD),
  steps: [
    {
      id: 'sign-up/password',
      component: SignUpPasswordStep,
      call: startSignUp,
      routes: ['POST /register/email/start'],
      on: { ok: { step: 'sign-up/email-code' } },
      captcha: true,
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { password_policy: 'Stay; the policy\'s rules show one per line.' },
    },
    {
      id: 'sign-up/email-code',
      component: CodeStep,
      enter: sendSignUpCode,
      call: verifySignUpCode,
      routes: [
        'POST /register/email/start', 'POST /register/email/verify', 'POST /register/email/password', 'POST /register/email/complete',
        'POST /email/otp/send', 'POST /email/otp/verify',
      ],
      on: { 'method:name': { step: 'sign-up/name' } },
      captcha: true,
      resumable: false,
      lostState: LOST,
      timers: { resend: 30 },
      exceptions: import.meta.env.PROD ? undefined : { 'A passwordless client': 'Sends the code itself and, for a new address, asks for the name afterwards (`sign-up/name`).' },
    },
    {
      id: 'sign-up/name',
      component: NameStep,
      call: saveName,
      routes: ['PUT /profile'],
      on: {},
      resumable: false,
      lostState: LOST,
    },
  ],
}
