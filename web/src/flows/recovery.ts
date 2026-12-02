/**
 * `recovery`: the five recovery pages, each starting the flow at its own step (`entries`):
 * - the emailed reset link: `email-request` → `email-sent`, and the link's page `email-password` → `email-done`;
 * - the texted reset: `phone-number` → `phone-code` → `phone-password` → `phone-done`;
 * - the recovery ladder for someone who cannot sign in: `identify` → `choose` → `code` (→ `choose` again when the
 *   account needs a second, different way) → `password` → `done`;
 * - "this was not me": `cancel` → `cancelled`.
 * The server answers the same whether or not an account exists, so no step can say "no such account".
 */
import { EmailRequestStep, PhoneNumberStep, RecoverIdentifyStep } from '@/pages/auth/steps/RecoveryEntryStep'
import { EmailPasswordStep, PhonePasswordStep, RecoverPasswordStep } from '@/pages/auth/steps/RecoveryPasswordStep'
import { PhoneCodeStep, RecoverCodeStep } from '@/pages/auth/steps/RecoveryCodeStep'
import { RecoverChooseStep } from '@/pages/auth/steps/RecoverChooseStep'
import {
  EmailSentStep, PasswordChangedStep, RecoverCancelledStep, RecoverCancelStep, RecoveredStep,
} from '@/pages/auth/steps/RecoveryDoneStep'
import { apiPost, initiatePhoneReset, requestPasswordReset, sendRecoveryCode, startRecovery } from '@/lib/api-helpers'
import { errorCode } from '@/lib/errors'
import { tr } from '@/lib/i18n'
import { RECOVERY_LOST_NOTICE } from './engine'
import type { FlowContext, FlowData, FlowDefinition, StepCall, StepDefinition } from './types'

const client = (ctx: FlowContext) => ctx.oauth.clientId || undefined
const val = (input: unknown) => (input as { value: string }).value
const patch = (ctx: FlowContext, p: Partial<FlowData['recovery']>) => ({ recovery: { ...ctx.data.recovery, ...p } })
const lost = (goTo: string, notice = true): StepDefinition['lostState'] => ({ goTo, notice: notice ? RECOVERY_LOST_NOTICE : undefined })

/** The words the recovery pages use for two refusals (the catalogue's `error.*` text is for the sign-in). */
async function words<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  } catch (err) {
    const code = errorCode(err)
    if (code === 'invalid_code') throw new Error(tr('recover.invalid_code', "That didn't work. Check the code, or try another way. After 5 tries, wait an hour."))
    if (code === 'invalid_token') throw new Error(tr('recover.expired', "This recovery has expired. Start again."))
    throw err
  }
}

const emailRequest: StepCall = async (ctx, input, env) => {
  await requestPasswordReset(val(input), await env.captchaToken(), client(ctx))
  return { outcome: 'ok', identifier: val(input) }
}
const emailPassword: StepCall = async (ctx, input) => {
  await apiPost(`/password/reset/${ctx.data.linkToken}`, { new_password: (input as { password: string }).password })
  return { outcome: 'ok' }
}

const phoneRequest: StepCall = async (ctx, input, env) => {
  const res = await initiatePhoneReset(val(input), await env.captchaToken(), client(ctx))
  return { outcome: 'ok', identifier: val(input), data: patch(ctx, { requestId: res.request_id }) }
}
// The texted code is checked together with the new password, so this step only keeps it.
const phoneCode: StepCall = async (ctx, input) => ({ outcome: 'ok', data: patch(ctx, { code: val(input) }) })
const phonePassword: StepCall = async (ctx, input) => {
  await apiPost('/reset-password/complete', {
    request_id: ctx.data.recovery?.requestId,
    phone: ctx.identifier,
    otp: ctx.data.recovery?.code,
    new_password: (input as { password: string }).password,
  })
  return { outcome: 'ok' }
}

const identify: StepCall = async (ctx, input, env) => {
  const id = val(input)
  // No token at first: the server asks for one only once this client has asked about many identifiers.
  const res = await words(async () => startRecovery(id, env.retry ? await env.captchaToken() : undefined, client(ctx)))
  return { outcome: 'ok', identifier: id, data: patch(ctx, { attemptId: res.attempt_id, proven: [] }) }
}
const choose: StepCall = async (ctx, input, env) => {
  const rung = val(input) as NonNullable<FlowData['recovery']['rung']>
  if (rung !== 'backup_code') await words(async () => sendRecoveryCode(ctx.data.recovery?.attemptId ?? '', rung, await env.captchaToken(), client(ctx)))
  return { outcome: 'ok', data: patch(ctx, { rung }) }
}
const code: StepCall = (ctx, input, env) => words(async () => {
  const r = ctx.data.recovery ?? {}
  const i = input as { value?: string; resend?: boolean; back?: boolean }
  // "Other ways": the attempt is still open, so this is a step forward to the choice, not a Back to a step that is gone.
  if (i.back) return { outcome: 'view:other' }
  if (i.resend) {
    await sendRecoveryCode(r.attemptId ?? '', r.rung ?? '', await env.captchaToken(), client(ctx))
    return { outcome: 'view:resent' }
  }
  const res = await apiPost<{ reset_token?: string }>('/recovery/verify', { attempt_id: r.attemptId, rung: r.rung, code: i.value })
  return res.reset_token
    ? { outcome: 'ok', data: patch(ctx, { resetToken: res.reset_token }) }
    : { outcome: 'view:more', data: patch(ctx, { proven: [...(r.proven ?? []), r.rung ?? ''] }) }
})
const recoverPassword: StepCall = (ctx, input) => words(async () => {
  const res = await apiPost<{ authenticator_removed: boolean; passkeys_removed?: boolean; factor_removal_held?: boolean; factor_removal_at?: string }>(
    '/recovery/complete', { reset_token: ctx.data.recovery?.resetToken, new_password: (input as { password: string }).password },
  )
  const at = res.factor_removal_held && res.factor_removal_at ? res.factor_removal_at : ''
  return { outcome: 'ok', data: patch(ctx, { removal: { authenticator: res.authenticator_removed, passkeys: res.passkeys_removed === true, at } }) }
})

const cancel: StepCall = async (ctx) => {
  await apiPost('/recovery/hold/cancel', { token: ctx.data.recovery?.cancelToken })
  return { outcome: 'ok' }
}

const X = import.meta.env.PROD

export const recoveryFlow: FlowDefinition = {
  id: 'recovery',
  page: 'recovery',
  start: 'recovery/identify',
  entries: ['recovery/email-request', 'recovery/email-password', 'recovery/phone-number', 'recovery/cancel'],
  defaults: {},
  steps: [
    // The emailed reset link.
    {
      id: 'recovery/email-request', component: EmailRequestStep, call: emailRequest, routes: ['POST /password/reset/request'],
      on: { ok: { step: 'recovery/email-sent' } }, captcha: true, resumable: true, lostState: lost('recovery/email-request', false),
      exceptions: X ? undefined : { 'The answer': 'The same whether or not the address has an account: "Check your email".' },
    },
    { id: 'recovery/email-sent', component: EmailSentStep, routes: [], on: {}, resumable: false, lostState: lost('recovery/email-request') },
    {
      id: 'recovery/email-password', component: EmailPasswordStep, call: emailPassword, routes: ['POST /password/reset/:token'],
      on: { ok: { step: 'recovery/email-done' } }, resumable: true, lostState: lost('recovery/email-password', false),
      exceptions: X ? undefined : { 'The link': 'Its token is in the address, so a refresh shows the form again; a spent or wrong one is refused with its words.' },
    },
    { id: 'recovery/email-done', component: PasswordChangedStep, routes: [], on: {}, resumable: false, lostState: lost('recovery/email-password', false) },
    // The texted reset.
    {
      id: 'recovery/phone-number', component: PhoneNumberStep, call: phoneRequest, routes: ['POST /reset-password/initiate'],
      on: { ok: { step: 'recovery/phone-code' } }, captcha: true, resumable: true, lostState: lost('recovery/phone-number', false),
    },
    {
      id: 'recovery/phone-code', component: PhoneCodeStep, call: phoneCode, routes: [],
      on: { ok: { step: 'recovery/phone-password' } }, resumable: false, lostState: lost('recovery/phone-number'),
      exceptions: X ? undefined : { 'The code': 'Not checked here: it travels with the new password, so a wrong one is refused at the next step.' },
    },
    {
      id: 'recovery/phone-password', component: PhonePasswordStep, call: phonePassword, routes: ['POST /reset-password/complete'],
      on: { ok: { step: 'recovery/phone-done' } }, resumable: false, lostState: lost('recovery/phone-number'),
    },
    { id: 'recovery/phone-done', component: PasswordChangedStep, routes: [], on: {}, resumable: false, lostState: lost('recovery/phone-number', false) },
    // The recovery ladder.
    {
      id: 'recovery/identify', component: RecoverIdentifyStep, call: identify, routes: ['POST /recovery/initiate'],
      on: { ok: { step: 'recovery/choose' } }, captcha: true, resumable: true, lostState: lost('recovery/identify', false),
      exceptions: X ? undefined : { 'The security check': 'The call goes without a token first; the server asks for one only once this client has asked about many identifiers.' },
    },
    {
      id: 'recovery/choose', component: RecoverChooseStep, call: choose, routes: ['POST /recovery/send'],
      on: { ok: { step: 'recovery/code' } }, captcha: true, resumable: false, lostState: lost('recovery/identify'),
      exceptions: X ? undefined : { 'A backup code': 'Sends nothing: goes straight to the code.' },
    },
    {
      id: 'recovery/code', component: RecoverCodeStep, call: code, routes: ['POST /recovery/send', 'POST /recovery/verify'],
      on: { ok: { step: 'recovery/password' }, 'view:more': { step: 'recovery/choose' }, 'view:other': { step: 'recovery/choose' } }, captcha: true, resumable: false, lostState: lost('recovery/identify'),
      exceptions: X ? undefined : {
        invalid_code: 'Stay, with the words that say to check the code or try another way.',
        invalid_token: 'Stay, with "This recovery has expired. Start again."',
        'Other ways': 'Goes to `recovery/choose` with the attempt kept (the way chosen sent its code, so that step is not one Back can return to).',
        'A second way is needed': 'An account with an authenticator app or a passkey needs two different ways: the first goes back to `recovery/choose` without the way it proved.',
      },
    },
    {
      id: 'recovery/password', component: RecoverPasswordStep, call: recoverPassword, routes: ['POST /recovery/complete'],
      on: { ok: { step: 'recovery/done' } }, resumable: false, lostState: lost('recovery/identify'),
    },
    { id: 'recovery/done', component: RecoveredStep, routes: [], on: {}, resumable: false, lostState: lost('recovery/identify', false) },
    // "This was not me".
    {
      id: 'recovery/cancel', component: RecoverCancelStep, call: cancel, routes: ['POST /recovery/hold/cancel'],
      on: { ok: { step: 'recovery/cancelled' } }, resumable: false, lostState: lost('recovery/cancel', false),
      exceptions: X ? undefined : { 'No token': 'The token leaves the address as soon as it is read, so a refresh finds none and says the link is incomplete.' },
    },
    { id: 'recovery/cancelled', component: RecoverCancelledStep, routes: [], on: {}, resumable: false, lostState: lost('recovery/cancel', false) },
  ],
}
