/**
 * `magic-link`: the page an emailed sign-in link opens (`/magic/:token`). The link is bound to the browser that asked
 * for it: that browser parked the app's request in `localStorage`. Opened there, the sign-in finishes like any other
 * (a second factor and terms included); opened anywhere else, it signs the person in there and says to go back to the
 * device where they started (CUJ 5), because the app's request and its PKCE verifier live with the app there.
 */
import { MagicLinkVerifyStep } from '@/pages/auth/steps/MagicLinkVerifyStep'
import { startWebSession } from '@/lib/api'
import { recallOAuthState, verifyMagicLink, type LoginResponse, type MagicLinkVerifyResponse } from '@/lib/api-helpers'
import { isOAuthFlow } from '@/lib/oauth'
import { afterFactor } from './calls'
import { signInDefaults, TO_CHANGE_PASSWORD } from './shared'
import type { FlowDefinition, StepCall } from './types'

const verify: StepCall = async (ctx) => {
  const parked = recallOAuthState()
  let answer
  try {
    answer = await verifyMagicLink(ctx.data.linkToken ?? '', parked?.clientId)
  } finally {
    // Verified or refused, the token is spent: out of the address bar, so a refresh never posts it again. The router
    // keeps the page (`/magic/:token?`) and the entry's own state.
    window.history.replaceState(window.history.state, '', `/magic/${window.location.search}`)
  }
  const request = parked && isOAuthFlow(parked) ? { oauth: parked } : {}
  // An account with an authenticator app (or none under a mandatory policy) gets the challenge: the `mfa` flow asks.
  if ('requires_mfa' in answer && answer.requires_mfa) {
    const next = afterFactor(answer as LoginResponse, 'otp')
    return { ...next, ...request, data: { ...next.data, parked: 'magic-link' } }
  }
  const res = answer as MagicLinkVerifyResponse
  // Opened in a browser that did not ask for the link: signed in here, and told where to finish.
  if (!parked) {
    // The link was made for an app, and the server gives only the hosted sign-in's own sessions a cookie
    // (`invalid_session`): the notice is the point either way, so a refusal here does not hide it.
    await startWebSession(res.access_token, res.refresh_token).catch(() => {})
    return { outcome: 'view:other-device', data: { otherDevice: true } }
  }
  return { ...afterFactor(answer as LoginResponse, 'otp'), ...request, data: { loginMethod: 'otp', parked: 'magic-link' } }
}

export const magicLinkFlow: FlowDefinition = {
  id: 'magic-link',
  page: 'magic-link',
  start: 'magic-link/verify',
  defaults: signInDefaults(TO_CHANGE_PASSWORD),
  steps: [
    {
      id: 'magic-link/verify',
      component: MagicLinkVerifyStep,
      enter: verify,
      routes: ['POST /magic-link/verify', 'POST /web/session'],
      on: {
        invalid_or_expired_link: { end: 'failed', code: 'invalid_or_expired_link' },
      },
      // The token leaves the address once verified, so a refresh never spends it twice: the step starts again and
      // finds no token.
      resumable: false,
      lostState: { goTo: 'magic-link/verify' },
      exceptions: import.meta.env.PROD ? undefined : {
        'No parked request': 'Signs in here and shows "go back to the device where you started" (the page, not a step).',
        invalid_or_expired_link: 'Ends `failed`; the page shows the error and a way back to sign in.',
      },
    },
  ],
}
