/**
 * `mfa`: the before-token stage (§1.2). No access token exists until the policy's second factor is satisfied, so every
 * flow that gets `requires_mfa` or `enrollment_required` continues here. The challenge (authenticator code, passkey or
 * backup code) ends in the tokens; forced enrolment adds a factor first, shows the backup codes, then ends the same way.
 * It may end `redirected`: an SSO organization's enrolment ends at the organization's sign-in.
 */
import { MfaBackupStep } from '@/pages/auth/steps/MfaBackupStep'
import { MfaChallengeStep } from '@/pages/auth/steps/MfaChallengeStep'
import { MfaEnrollStep } from '@/pages/auth/steps/MfaEnrollStep'
import { ApiError } from '@/lib/api'
import {
  apiPost, fetchMfaFactors, isExistingFactorRefusal, verifyMfa,
} from '@/lib/api-helpers'
import { errorCode } from '@/lib/errors'
import { tr } from '@/lib/i18n'
import { formatAttestationForServer, parsePublicKeyCreationOptions } from '@/lib/webauthn'
import { afterFactor, beginSso, identifierOf, isEmailId, MFA_GONE, mfaPasskey } from './calls'
import { LOST, signInDefaults, TO_CHANGE_PASSWORD } from './shared'
import type { CallResult, FlowContext, FlowData, FlowDefinition, FlowEnv, StepCall } from './types'

const gone = Object.fromEntries(MFA_GONE.map((code) => [code, { step: 'identify/identifier' }])) as Record<string, { step: string }>

// ── Challenge ──
/** The passkey as a second factor; failing, or cancelling, is silent: the code is still there. */
async function tryPasskey(ctx: FlowContext): Promise<CallResult | null> {
  try {
    return await mfaPasskey(ctx)
  } catch {
    return null
  }
}

/** The step the challenge shows when the passkey is not (or no longer) the way: the code, else a backup code. */
function codeOrBackup(ctx: FlowContext, methods: string[]): CallResult {
  return {
    outcome: methods.includes('totp') ? 'view:totp' : 'method:backup-code',
    data: { mfa: { ...ctx.data.mfa, methods, tried: true } },
  }
}

const challengeEnter: StepCall = async (ctx) => {
  const methods = ctx.data.mfa?.methods ?? ['totp']
  // A passkey is offered first, once; cancelling it falls back to the code.
  if (methods.includes('passkey') && !ctx.data.mfa?.tried) {
    const done = await tryPasskey(ctx)
    if (done) return done
  }
  return codeOrBackup(ctx, methods)
}

const challenge: StepCall = async (ctx, input) => {
  const methods = ctx.data.mfa?.methods ?? ['totp']
  const via = (input as { via?: string }).via
  if (via === 'backup') return { outcome: 'method:backup-code' }
  if (via === 'passkey') return (await tryPasskey(ctx)) ?? codeOrBackup(ctx, methods)
  const res = await verifyMfa(ctx.tokens.mfa ?? '', (input as { code: string }).code, 'totp', ctx.oauth.clientId)
  return afterFactor(res, 'password', true)
}

const backup: StepCall = async (ctx, input) => {
  const methods = ctx.data.mfa?.methods ?? ['totp']
  const via = (input as { via?: string }).via
  if (via === 'totp') return { outcome: 'method:totp' }
  if (via === 'passkey') return (await tryPasskey(ctx)) ?? { outcome: 'view:backup' as const, data: { mfa: { ...ctx.data.mfa, methods } } }
  const res = await verifyMfa(ctx.tokens.mfa ?? '', (input as { code: string }).code.trim(), 'backup', ctx.oauth.clientId)
  return afterFactor(res, 'password', true)
}

// ── Enrolment ──
const unauthorized = (err: unknown) => err instanceof ApiError && err.status === 401

/** The enrolment token is a 10-minute bearer; a 401 means it is gone. An account with a factor cannot add one here. */
async function guarded(run: () => Promise<CallResult>): Promise<CallResult> {
  try {
    return await run()
  } catch (err) {
    if (unauthorized(err)) {
      return { outcome: 'method:identify', notice: tr('ul.session_expired_please_sign_in_again', "Your session ended. Sign in again.") }
    }
    // The account already has a passkey or an authenticator app (server 39550c8): sign in with it, then add another
    // from Security.
    if (isExistingFactorRefusal(err)) {
      return {
        outcome: 'method:identify',
        notice: tr('ul.this_account_already_has_a_passkey', "This account already has a passkey or an authenticator app. Sign in with it to continue. You can add another one from Security in your account."),
      }
    }
    throw err
  }
}

type Enroll = FlowData['enroll']
const enrollOf = (ctx: FlowContext): Enroll => ({ factors: [], view: 'pick', ...ctx.data.enroll })

async function startTotp(ctx: FlowContext, base: Enroll): Promise<CallResult> {
  const res = await apiPost<{ qr_uri: string; secret: string }>('/2fa/totp/setup', {}, ctx.tokens.mfa)
  // Rendered locally so the secret never leaves the page.
  const QRCode = (await import('qrcode')).default
  const qr = await QRCode.toDataURL(res.qr_uri, {
    width: 200,
    margin: 2,
    color: { dark: '#000000', light: '#FFFFFF' }, // design-allow: hex (a QR code is dark on light in every theme)
  })
  return { outcome: 'view:totp', data: { enroll: { ...base, view: 'totp', qr, secret: res.secret } } }
}

const enrollEnter: StepCall = (ctx) =>
  guarded(async () => {
    // The public view may not list factors; then offer what the browser can do and let the server decide.
    const allowed = (await fetchMfaFactors()) ?? ['totp', 'webauthn']
    const canPasskey = typeof window !== 'undefined' && !!window.PublicKeyCredential
    const factors = allowed.filter((f) => f === 'totp' || (f === 'webauthn' && canPasskey))
    if (factors.length === 0) throw new Error(tr('ul.this_browser_cannot_set_up_2', "This browser can't set up 2-step verification. Try another browser."))
    const base: Enroll = { ...enrollOf(ctx), factors, view: 'pick', qr: undefined, secret: undefined, passkeyEnrolled: false, backupCodes: undefined }
    if (factors.length === 1 && factors[0] === 'totp') return startTotp(ctx, base)
    return { outcome: 'view:pick', data: { enroll: base } }
  })

async function enableTotp(ctx: FlowContext, code: string): Promise<CallResult> {
  const enroll = enrollOf(ctx)
  const enabled = await apiPost<{ enabled: boolean; backup_codes: string[] }>('/2fa/totp/enable', { code }, ctx.tokens.mfa)
  const codes = enabled.backup_codes
  // The enrolment token signs nobody in: show the backup codes, then send the person to their organization.
  if (enroll.sso) return { outcome: 'view:backup', data: { enroll: { ...enroll, view: 'backup', backupCodes: codes } } }
  // Finish the sign-in with the same code while it is still fresh. The result is held, not ended, so the backup codes
  // can be shown first; Continue ends the flow with it.
  const res = await verifyMfa(ctx.tokens.mfa ?? '', code, 'totp', ctx.oauth.clientId)
  if (!res.access_token) throw new Error(tr('ul.sign_in_did_not_finish_enter', "Couldn't finish signing in. Enter the code again."))
  return {
    outcome: 'view:backup',
    tokens: { access: res.access_token, refresh: res.refresh_token ?? '' },
    data: { loginMethod: 'password', enroll: { ...enroll, view: 'backup', backupCodes: codes } },
  }
}

async function enrollPasskey(ctx: FlowContext, env: FlowEnv): Promise<CallResult> {
  const enroll = enrollOf(ctx)
  if (!enroll.passkeyEnrolled) {
    try {
      const start = await apiPost<{ challenge: unknown; session_id: string }>('/2fa/passkey/register/start', {}, ctx.tokens.mfa)
      const publicKey = parsePublicKeyCreationOptions(start.challenge)
      const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
      if (!credential) return { outcome: 'view:pick' }
      await apiPost('/2fa/passkey/register/finish', {
        session_id: start.session_id,
        name: `${navigator.platform}, ${new Date().toLocaleDateString()}`,
        credential: formatAttestationForServer(credential),
      }, ctx.tokens.mfa)
    } catch (err) {
      if ((err as { name?: string })?.name === 'NotAllowedError') throw new Error(tr('ul.passkey_setup_was_cancelled', "Passkey setup was cancelled."))
      throw err
    }
  }
  const saved: Enroll = { ...enroll, passkeyEnrolled: true }
  // The passkey now exists. An enrolment for SSO ends at the organization's sign-in, which links the account with it;
  // any other enrolment finishes the login through the normal passkey MFA path.
  if (enroll.sso) return beginSso(ctx.oauth, enroll.sso.slug, isEmailId(identifierOf(ctx)) ? identifierOf(ctx) : undefined, env)
  try {
    const done = await mfaPasskey(ctx)
    return { ...done, data: { ...done.data, enroll: saved } }
  } catch (err) {
    if (MFA_GONE.includes(errorCode(err) as (typeof MFA_GONE)[number]) || unauthorized(err)) throw err
    return { outcome: 'view:pick', data: { enroll: saved }, notice: tr('ul.passkey_saved_but_sign_in_did', "Passkey saved, but couldn't finish signing in. Try again.") }
  }
}

const enroll: StepCall = (ctx, input, env) =>
  guarded(async () => {
    const act = input as { action: 'totp' | 'pick' | 'enable' | 'passkey' | 'continue'; code?: string }
    const current = enrollOf(ctx)
    if (act.action === 'pick') return { outcome: 'view:pick', data: { enroll: { ...current, view: 'pick' } } }
    if (act.action === 'totp') return startTotp(ctx, current)
    if (act.action === 'enable') return enableTotp(ctx, act.code ?? '')
    if (act.action === 'passkey') return enrollPasskey(ctx, env)
    // Continue: the sign-in held after the codes were shown, or the organization's sign-in.
    if (current.sso) return beginSso(ctx.oauth, current.sso.slug, isEmailId(identifierOf(ctx)) ? identifierOf(ctx) : undefined, env)
    return ctx.tokens.access ? { outcome: 'ok' } : { outcome: 'view:backup' }
  })

export const mfaFlow: FlowDefinition = {
  id: 'mfa',
  page: 'mfa',
  start: 'mfa/challenge',
  defaults: signInDefaults(TO_CHANGE_PASSWORD),
  steps: [
    {
      id: 'mfa/challenge',
      component: MfaChallengeStep,
      enter: challengeEnter,
      call: challenge,
      routes: ['POST /login/mfa', 'POST /login/mfa/passkey/start', 'POST /login/mfa/passkey/finish'],
      on: { ...gone, 'method:backup-code': { step: 'mfa/backup-code' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : {
        invalid_code: 'Stay; the code field is cleared and keeps focus.',
        mfa_expired: 'Lost state: back to identify with "That took too long. Sign in again.".',
        mfa_attempts_exceeded: 'Lost state: back to identify with "That took too long. Sign in again.".',
        'A passkey among the factors': 'Offered first, once; cancelling falls back to the code.',
        'Back': 'Goes to the earlier step\'s lost-state target (identify, with the notice): the server took that step.',
      },
    },
    {
      id: 'mfa/backup-code',
      component: MfaBackupStep,
      call: backup,
      routes: ['POST /login/mfa', 'POST /login/mfa/passkey/start', 'POST /login/mfa/passkey/finish'],
      on: { ...gone, 'method:totp': { step: 'mfa/challenge' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { invalid_code: 'Stay; the field keeps what was typed.' },
    },
    {
      id: 'mfa/enroll',
      component: MfaEnrollStep,
      enter: enrollEnter,
      call: enroll,
      routes: [
        'POST /2fa/totp/setup', 'POST /2fa/totp/enable', 'POST /2fa/passkey/register/start', 'POST /2fa/passkey/register/finish',
        'POST /login/mfa', 'POST /login/mfa/passkey/start', 'POST /login/mfa/passkey/finish', 'POST /sso/:org_slug/start',
      ],
      on: { ...gone, 'method:identify': { step: 'identify/identifier' }, 'method:sso-redirect': { end: 'redirected' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : {
        'An SSO organization': 'Adds the factor, shows the backup codes, then ends `redirected` at the organization\'s sign-in.',
        'The enrolment token is gone (401)': 'Lost state: back to identify with "Your session ended".',
        existing_factor_sign_in_required: 'Lost state: back to identify, saying to sign in with the factor the account has.',
      },
    },
  ],
}
