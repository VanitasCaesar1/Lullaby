import { useState, useEffect } from 'react'
import { CardHeader } from '@/components/soft/soft-kit'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useNavigate } from 'react-router'
import { AlertTriangle, Link2 } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { Spinner } from '@/components/shadcn/spinner'
import { IconBadge, ScopeList, StepHeader, TextLink } from '@/pages/auth/signin-parts'
import { authedFetch } from '@/lib/api'
import { dropConsentToken, heldConsentToken, leaveForApp } from '@/lib/oauth'
import { useAuth } from '@/lib/auth'
import { currentPath, signInPath } from '@/lib/returnTo'
import { brandText, loadBrand, useBrand } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { getOAuthParams } from '@/lib/oauth'

interface ConsentData {
  client_name: string
  scopes: string[]
  redirect_uri: string
}

/** What each scope lets the app do, in the page's language. */
function scopeDescriptions(): Record<string, string> {
  return {
    openid: tr('scope.openid', "Verify your identity"),
    profile: tr('scope.profile', "View your name and profile picture"),
    email: tr('scope.email', "View your email address"),
    phone: tr('scope.phone', "View your phone number"),
    offline_access: tr('scope.offline_access', "Stay signed in"),
  }
}

/**
 * `/authorize/consent`: a signed-in person allows or denies a third-party app. The decision is posted as one of:
 * - the access token of the app's own sign-in, as `Authorization: Bearer`, when the sign-in page opened this page in
 *   the app (lib/oauth.ts holds it in memory for this exact request). That sign-in never becomes a cookie (server
 *   647938a);
 * - otherwise the Lullaby session cookie of a hosted sign-in (signed in to the account pages, or sent to sign in
 *   and back here).
 */
export function ConsentPage() {
  const navigate = useNavigate()
  // Read once: the held token is for the query this page opened with.
  const [bearer] = useState(() => heldConsentToken(window.location.search))
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [consent, setConsent] = useState<ConsentData | null>(null)
  const [error, setError] = useState('')
  const [auth] = useAuth()

  useEffect(() => {
    if (!bearer && auth.loading) return
    // Consent is the answer of a signed-in person. Sign in first and come back to this exact URL:
    // it carries the whole authorization request (state, PKCE challenge, nonce).
    if (!bearer && !auth.authenticated) {
      window.location.replace(signInPath(currentPath()))
      return
    }
    const params = new URLSearchParams(window.location.search)
    const clientId = params.get('client_id')
    const scopes = params.get('scope')?.split(' ') || []
    const redirectUri = params.get('redirect_uri') || ''

    if (!clientId) {
      setError(tr('consent.missing_client', "Missing client_id parameter"))
      setLoading(false)
      return
    }

    loadBrand(clientId)
      .then((branding) => {
        if (!branding || branding.clientId !== clientId) throw new Error(tr('consent.client_not_found', "Client not found"))
        setConsent({
          client_name: branding.name || tr('consent.an_app', "An app"),
          scopes,
          redirect_uri: redirectUri,
        })
      })
      .catch(() => setError(tr('consent.unable_to_load', "Unable to load application details")))
      .finally(() => setLoading(false))
  }, [bearer, auth.loading, auth.authenticated])

  const brand = useBrand(new URLSearchParams(window.location.search).get('client_id') ?? getOAuthParams().clientId)

  const handleConsent = async (allow: boolean) => {
    setSubmitting(true)
    setError('')
    try {
      const params = new URLSearchParams(window.location.search)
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
          consent: allow ? 'allow' : 'deny',
        }),
      }
      // The app's sign-in token goes only to this same-origin route, never with the cookie.
      const res = bearer
        ? await fetch('/authorize/consent', {
          ...init,
          credentials: 'omit',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearer}` },
        })
        : await authedFetch('/authorize/consent', { ...init, headers: { 'Content-Type': 'application/json' } })
      if (res.status === 401) {
        dropConsentToken()
        // The app's sign-in token expired: sign in to the app again, with this same request (the query is the
        // app's authorization request). The cookie session is gone: sign in and come back to this page.
        window.location.href = bearer ? `/universal-login${window.location.search}` : signInPath(currentPath())
        return
      }
      const data = await res.json().catch(() => ({}))
      if (data.redirect_uri) {
        dropConsentToken()
        leaveForApp(data.redirect_uri, params.get('client_id') ?? '', navigate)
        return
      }
      setError(data.error_description || data.error || tr('consent.failed', "Authorization failed. Try again."))
    } catch {
      setError(tr('common.network_error', "Network error. Please try again."))
    }
    setSubmitting(false)
  }

  return (
    <SignInFrame size="wide">
      {loading ? (
        <div className="flex justify-center py-12"><Spinner className="size-8" /></div>
      ) : error && !consent ? (
        <div className="text-center">
          <IconBadge tone="warning"><AlertTriangle /></IconBadge>
          <CardHeader role="alert" title={error} className="mb-4 mt-4" />
          <TextLink href="/">{tr('consent.back_to_account', "Back to your account")}</TextLink>
        </div>
      ) : consent && (
        <>
          <div className="text-center">
            <IconBadge><Link2 /></IconBadge>
          </div>
          <StepHeader title={consent.client_name} className="mb-6">
            {brandText(brand, 'consent.subtitle', 'wants to access your account')}
          </StepHeader>

          <p className="m-0 mb-3 text-body-sm font-medium text-[var(--lx-fg-muted)]">{tr('consent.this_will_allow', "This will allow the app to:")}</p>
          <ScopeList scopes={consent.scopes} describe={scopeDescriptions()} />

          <div className="mt-6 grid grid-cols-2 gap-3">
            <Button type="button" variant="outline" className="w-full" onClick={() => handleConsent(false)} disabled={submitting}>
              {brandText(brand, 'consent.deny', 'Deny')}
            </Button>
            <Button type="button" className="w-full" onClick={() => handleConsent(true)} disabled={submitting} aria-busy={submitting || undefined}>
              {submitting && <Spinner aria-hidden />} {brandText(brand, 'consent.allow', 'Allow')}
            </Button>
          </div>

          <ErrorMessage live error={error} className="mt-4 empty:mt-0" />

          <p className="m-0 mt-4 text-center text-label leading-5 text-[var(--lx-fg-muted)]">
            {tr('consent.revoke_anytime', "You can revoke access anytime from your")}{' '}
            <TextLink href="/account/apps" className="text-label font-medium">{tr('consent.connected_apps', "Connected Apps")}</TextLink>
          </p>
        </>
      )}
    </SignInFrame>
  )
}
