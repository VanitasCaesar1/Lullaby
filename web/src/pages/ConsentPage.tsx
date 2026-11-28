import { useEffect, useState } from 'react'
import { consentFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { useAuth } from '@/lib/auth'
import { getOAuthParams, heldConsentToken } from '@/lib/oauth'
import { signInForConsent } from '@/lib/returnTo'

/** The consent screen's flow (flows/consent.ts), run once a person is known to be signed in. */
function Consent({ bearer }: { bearer: string | null }) {
  const [oauth] = useState(() => getOAuthParams())
  const handle = useFlow(consentFlow, { oauth, data: { consentApp: { bearer: bearer ?? undefined } }, page: 'consent' })
  return <FlowFrame handle={handle} />
}

/**
 * `/authorize/consent`: where `GET /oauth/authorize` sends a signed-in person when a third-party app needs their
 * answer, with the same query (client_id, redirect_uri, response_type, scope, state, code_challenge,
 * code_challenge_method, nonce, and the organization and ui_locales that the frame and lib/i18n.ts read). The person
 * allows or denies the app. The decision is posted as one of:
 * - the access token of the app's own sign-in, as `Authorization: Bearer`, when the sign-in page opened this page in
 *   the app (lib/oauth.ts holds it in memory for this exact request). That sign-in never becomes a cookie (server
 *   647938a);
 * - otherwise the Lullaby session cookie of a hosted sign-in (signed in to the account pages, or sent to sign in
 *   and back here).
 *
 * Consent is the answer of a signed-in person. Without the app's token, the page signs in first and comes back to this
 * exact URL: it carries the whole authorization request (state, PKCE challenge, nonce). The `consent` flow runs
 * meanwhile (loading the app's details needs no sign-in), so the card does not change under the person.
 */
export function ConsentPage() {
  // Read once: the held token is for the query this page opened with.
  const [bearer] = useState(() => heldConsentToken(window.location.search))
  const [auth] = useAuth()
  const signedOut = !bearer && !auth.loading && !auth.authenticated
  useEffect(() => {
    if (signedOut) window.location.replace(signInForConsent())
  }, [signedOut])

  return <Consent bearer={bearer} />
}
