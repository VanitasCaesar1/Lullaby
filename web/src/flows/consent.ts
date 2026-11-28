/**
 * `consent`: where `GET /authorize` sends a signed-in person when a third-party app needs their answer
 * (`/authorize/consent`, with the app's whole request in the address). The page makes sure someone is signed in (or that
 * the app's own sign-in left its token in memory) before it runs this flow:
 * - `consent/load`: the app's name from its branding; a link with no client, or an app that is not found, goes to
 *   `consent/error`;
 * - `consent/ask`: Allow or Deny, posted to `POST /authorize/consent` with the app's token as the bearer when the sign-in
 *   page opened this page in the app (it is never sent with a cookie), else with the session cookie. The answer leaves for
 *   the app (`followOAuthResult` and `leaveForApp`, the same ending `finishSignIn` uses). A refused token or session sends
 *   the person to sign in again with this same request.
 */
import { ConsentAskStep, ConsentErrorStep, ConsentLoadStep } from '@/pages/auth/steps/ConsentStep'
import { authedFetch } from '@/lib/api'
import { loadBrand } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { dropConsentToken, leaveForApp } from '@/lib/oauth'
import { signInForConsent } from '@/lib/returnTo'
import type { FlowDefinition, StepCall } from './types'

const load: StepCall = async (ctx) => {
  const app = ctx.data.consentApp
  const params = new URLSearchParams(window.location.search)
  const clientId = params.get('client_id')
  const fail = (error: string) => ({ outcome: 'view:error' as const, data: { consentApp: { ...app, error } } })
  if (!clientId) return fail(tr('consent.missing_client', "This sign-in link is incomplete. Go back to the app and try again."))
  try {
    const brand = await loadBrand(clientId)
    if (!brand || brand.clientId !== clientId) throw new Error('client_not_found')
    return { outcome: 'ok', data: { consentApp: { ...app, name: brand.name || tr('consent.an_app', "An app"), scopes: params.get('scope')?.split(' ') || [] } } }
  } catch {
    return fail(tr('consent.unable_to_load', "Couldn't load this app's details. Go back to the app and try again."))
  }
}

const ask: StepCall = async (ctx, input, env) => {
  const params = new URLSearchParams(window.location.search)
  const bearer = ctx.data.consentApp?.bearer
  const init: RequestInit = {
    method: 'POST',
    body: JSON.stringify({
      client_id: params.get('client_id'),
      scope: params.get('scope'),
      redirect_uri: params.get('redirect_uri'),
      state: params.get('state'),
      response_type: params.get('response_type'),
      code_challenge: params.get('code_challenge'),
      code_challenge_method: params.get('code_challenge_method'),
      nonce: params.get('nonce'),
      consent: (input as { allow: boolean }).allow ? 'allow' : 'deny',
    }),
  }
  // The app's sign-in token goes only to this same-origin route, never with the cookie.
  const res = bearer
    ? await fetch('/authorize/consent', { ...init, credentials: 'omit', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearer}` } })
    : await authedFetch('/authorize/consent', { ...init, headers: { 'Content-Type': 'application/json' } })
  if (res.status === 401) {
    // The app's sign-in token expired (sign in to the app again, with this same request), or the cookie session is gone
    // (sign in and come back to this page).
    dropConsentToken()
    env.leave(bearer ? `/universal-login${window.location.search}` : signInForConsent())
    return { outcome: 'ok' }
  }
  const data = await res.json().catch(() => ({}))
  if (data.redirect_uri) {
    dropConsentToken()
    leaveForApp(data.redirect_uri, params.get('client_id') ?? '', env.navigate)
    return { outcome: 'ok' }
  }
  throw new Error(data.error_description || data.error || tr('consent.failed', "Couldn't send your answer to the app. Try again."))
}

const LOAD = { goTo: 'consent/load' }

export const consentFlow: FlowDefinition = {
  id: 'consent',
  page: 'consent',
  start: 'consent/load',
  defaults: {},
  steps: [
    {
      id: 'consent/load', component: ConsentLoadStep, enter: load, routes: ['GET /branding'],
      on: { ok: { step: 'consent/ask' }, 'view:error': { step: 'consent/error' } }, resumable: false, lostState: LOAD, wide: true,
    },
    {
      id: 'consent/ask', component: ConsentAskStep, call: ask, routes: ['POST /authorize/consent'],
      on: { ok: { end: 'redirected' } }, resumable: false, lostState: LOAD, wide: true,
      exceptions: import.meta.env.PROD ? undefined : {
        'Refused (401)': 'Leaves to sign in again with this request: to the app\'s sign-in when it held the token, else the hosted sign-in with a way back here.',
        'Any other refusal': 'Stay; the server\'s words, or "Couldn\'t send your answer to the app".',
      },
    },
    { id: 'consent/error', component: ConsentErrorStep, routes: [], on: {}, resumable: false, lostState: LOAD, wide: true },
  ],
}
