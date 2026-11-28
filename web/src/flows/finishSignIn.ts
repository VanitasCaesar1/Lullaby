/**
 * `finish`: the after-token stage (§1.2), the one ending every sign-in shares (UniversalLogin, MagicLink and SsoFinish
 * stop writing their own). A flow ends `signed_in` and this runs, only with an access token in the context:
 *
 * 1. `finish/passkey-nudge`: the silent offer to add a passkey (no screen; it never blocks);
 * 2. `finish/return`: `POST /authorize` with the app's request, or the web session for the account pages. It makes no
 *    pre-check for terms: it shows `finish/terms` only when the server refuses with `terms_required`;
 * 3. `finish/consent`: an app that needs the person's consent is answered on the consent page, opened in the app with
 *    the sign-in's token held in memory (`followOAuthResult`, `holdConsentToken`).
 */
import { TermsStep } from '@/pages/auth/steps/TermsStep'
import { startWebSession } from '@/lib/api'
import { acceptTerms, fetchRequiredTerms, forgetOAuthState } from '@/lib/api-helpers'
import { errorCode } from '@/lib/errors'
import { completeOAuthFlow, endSsoFlow, followOAuthResult, isOAuthFlow } from '@/lib/oauth'
import { postSignInPath, safeReturnTo } from '@/lib/returnTo'
import { silentPasskeyEnrollment } from '@/lib/webauthn'
import { LOST } from './shared'
import type { FlowContext, FlowDefinition, StepCall } from './types'

const access = (ctx: FlowContext) => ctx.tokens.access ?? ''

/** What the sign-in parked, dropped once the sign-in is done. */
function dropParked(ctx: FlowContext) {
  if (ctx.data.parked === 'magic-link') forgetOAuthState()
  if (ctx.data.parked === 'sso') endSsoFlow()
}

const nudge: StepCall = async (ctx) => {
  await silentPasskeyEnrollment(access(ctx), ctx.data.loginMethod ?? 'password').catch(() => {})
  return { outcome: 'ok' }
}

const finishReturn: StepCall = async (ctx, _input, env) => {
  try {
    if (isOAuthFlow(ctx.oauth)) {
      const redirectUrl = await completeOAuthFlow(access(ctx), ctx.oauth)
      // An app that needs consent is answered on the consent page, which `finish/consent` opens.
      if (redirectUrl.startsWith('/authorize/consent?')) return { outcome: 'consent_required', data: { consentUrl: redirectUrl } }
      dropParked(ctx)
      followOAuthResult(redirectUrl, access(ctx), env.navigate)
      return { outcome: 'ok' }
    }
    // No OAuth client waiting: this is a sign-in to the account pages. Trade the tokens for the session cookie, and go
    // back to the page it was for, else an invitation opened while signed out. A full load, so the auth provider asks
    // who is signed in.
    await startWebSession(access(ctx), ctx.tokens.refresh ?? '')
    dropParked(ctx)
    env.leave(safeReturnTo(ctx.data.returnTo) ?? postSignInPath())
    return { outcome: 'ok' }
  } catch (err) {
    // The server asks for the terms before it issues a code: show the terms step, then finish again.
    if (errorCode(err) === 'terms_required') {
      const terms = await fetchRequiredTerms(access(ctx), ctx.oauth.clientId)
      if (terms) return { outcome: 'terms_required', data: { terms } }
    }
    throw err
  }
}

const accept: StepCall = async (ctx) => {
  await acceptTerms(access(ctx))
  return { outcome: 'ok' }
}

const consent: StepCall = async (ctx, _input, env) => {
  followOAuthResult(ctx.data.consentUrl ?? '', access(ctx), env.navigate)
  dropParked(ctx)
  return { outcome: 'ok' }
}

export const finishFlow: FlowDefinition = {
  id: 'finish',
  start: 'finish/passkey-nudge',
  needsToken: true,
  defaults: {},
  steps: [
    {
      id: 'finish/passkey-nudge',
      enter: nudge,
      routes: ['GET /2fa/passkeys', 'POST /2fa/passkey/register/start', 'POST /2fa/passkey/register/finish'],
      on: { ok: { step: 'finish/return' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { 'Any failure': 'Skipped: the nudge never blocks a sign-in.' },
    },
    {
      id: 'finish/return',
      enter: finishReturn,
      routes: ['POST /authorize', 'POST /web/session'],
      on: {
        ok: { end: 'redirected' },
        consent_required: { step: 'finish/consent' },
        terms_required: { step: 'finish/terms' },
      },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { terms_required: 'Shows `finish/terms`; no pre-check is made.' },
    },
    {
      id: 'finish/terms',
      component: TermsStep,
      call: accept,
      routes: ['GET /account/legal/pending', 'POST /account/consents'],
      on: { ok: { step: 'finish/return' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { 'Reached': 'Only from a `terms_required` refusal of `POST /authorize`; accepting runs `finish/return` again.' },
    },
    {
      id: 'finish/consent',
      enter: consent,
      routes: ['POST /authorize/consent'],
      on: { ok: { end: 'redirected' } },
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { 'The call': 'Made by the consent page this step opens (it moves onto definitions in Phase 5).' },
    },
  ],
}
