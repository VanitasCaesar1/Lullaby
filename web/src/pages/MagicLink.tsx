import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { XCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Spinner } from '@/components/shadcn/spinner'
import { IconBadge, NoticeLink, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { startWebSession } from '@/lib/api'
import { tr } from '@/lib/i18n'
import { postSignInPath } from '@/lib/returnTo'
import { completeOAuthFlow, followOAuthResult, isOAuthFlow, type OAuthParams } from '@/lib/oauth'
import {
  acceptTerms, fetchRequiredTerms, forgetOAuthState, redirectIfSsoRequired, recallOAuthState, verifyMagicLink,
  type MagicLinkVerifyResponse, type PendingTerms,
} from '@/lib/api-helpers'
import { describeError, errorCode } from '@/lib/errors'

interface MagicLinkProps {
  token: string
}

/** The terms the app asks for before it gets a code, with the sign-in's token and the request they finish. */
interface TermsView {
  terms: PendingTerms
  token: string
  oauth: OAuthParams
}

/**
 * Landing page of the emailed sign-in link (`/magic/:token`). Posts the token to
 * /magic-link/verify, then finishes like Universal Login: with the OAuth request parked by
 * the page that sent the link it completes that flow; without one it signs in to the account.
 * An app that asks for the current terms gets a terms step first (as `SsoFinish` does).
 */
export function MagicLink({ token }: MagicLinkProps) {
  const navigate = useNavigate()
  const [error, setError] = useState('')
  const [termsView, setTermsView] = useState<TermsView | null>(null)
  const [termsAccepted, setTermsAccepted] = useState(false)
  const [pending, setPending] = useState(false)
  const [termsError, setTermsError] = useState('')
  // The token works once and StrictMode runs effects twice in development.
  const started = useRef(false)

  /** Finish the app's request with the sign-in's token, or ask for the terms the server wants first. */
  async function finishApp(accessToken: string, oauth: OAuthParams): Promise<void> {
    try {
      const redirectUrl = await completeOAuthFlow(accessToken, oauth)
      forgetOAuthState()
      // A consent page is opened in the app with this sign-in's access token in memory (lib/oauth.ts).
      followOAuthResult(redirectUrl, accessToken, navigate)
    } catch (err) {
      if (errorCode(err) === 'terms_required') {
        const terms = await fetchRequiredTerms(accessToken, oauth.clientId)
        if (terms) {
          setTermsAccepted(false)
          setPending(false)
          setTermsView({ terms, token: accessToken, oauth })
          return
        }
      }
      throw err
    }
  }

  useEffect(() => {
    if (started.current) return
    started.current = true

    async function run() {
      const oauth = recallOAuthState()
      const answer = await verifyMagicLink(token, oauth?.clientId)
      // This page has no step for the authenticator code; the sign-in page does.
      if ('requires_mfa' in answer && answer.requires_mfa) {
        throw new Error(answer.enrollment_required
          ? tr('magic.needs_2sv_setup', "Your account needs 2-step verification. Go back and sign in with a code or your password, and you'll be asked to set it up.")
          : tr('magic.needs_2sv', "This account uses an authenticator app. Go back and sign in with a code or your password, and you'll be asked for the app's code next."))
      }
      const res = answer as MagicLinkVerifyResponse
      if (oauth && isOAuthFlow(oauth)) {
        await finishApp(res.access_token, oauth)
        return
      }
      await startWebSession(res.access_token, res.refresh_token)
      window.location.href = postSignInPath()
    }

    run().catch((err) => {
      setError(describeError(err))
      redirectIfSsoRequired(err, recallOAuthState() ?? undefined)
    })
  }, [token, navigate])

  if (termsView && !error) {
    const { terms, token: accessToken, oauth } = termsView
    const accept = async (e: React.FormEvent) => {
      e.preventDefault()
      if (!termsAccepted) { setTermsError(tr('ul.tick_the_box_to_continue', "Tick the box to continue")); return }
      setPending(true)
      setTermsError('')
      try {
        await acceptTerms(accessToken)
        await finishApp(accessToken, oauth)
      } catch (err) {
        setTermsError(describeError(err))
        setPending(false)
      }
    }
    return (
      <SignInFrame page="magic-link">
        <StepHeader title={tr('ul.before_you_continue', "Before you continue")}>
          {tr('sso.app_needs_terms', "The app needs you to accept its terms of service and privacy policy.")}
        </StepHeader>
        <form onSubmit={accept} className="flex flex-col gap-5">
          <NoticeLink href={terms.body_url}>
            {terms.title ?? tr('ul.terms_and_privacy', "Terms of service and privacy policy")}
          </NoticeLink>
          <label className="flex cursor-pointer items-start gap-3 text-body leading-5 text-[var(--lx-fg)]">
            <Checkbox checked={termsAccepted} onCheckedChange={(v) => setTermsAccepted(v === true)} className="mt-px size-5 rounded-md" />
            <span>{tr('ul.i_have_read_and_accept_them', "I have read and accept them")}</span>
          </label>
          <ErrorMessage error={termsError} />
          <SubmitButton pending={pending} busy={tr('ul.continuing', "Continuing…")}>{tr('ul.continue', "Continue")}</SubmitButton>
        </form>
      </SignInFrame>
    )
  }

  return (
    <SignInFrame page="magic-link">
      <div className="text-center">
        {!error && (
          <div className="py-8" role="status" aria-live="polite">
            <div className="mb-4 flex justify-center"><Spinner aria-hidden className="size-8" /></div>
            <p className="m-0 text-body text-[var(--lx-fg-muted)]">{tr('magic.signing_in', "Signing you in…")}</p>
          </div>
        )}

        {error && (
          <div role="alert">
            <IconBadge tone="error"><XCircle /></IconBadge>
            <StepHeader title={tr('magic.failed', "Couldn't sign you in")} className="mb-6">{error}</StepHeader>
            <TextLink href="/universal-login">{tr('common.back_to_sign_in', "Back to sign in")}</TextLink>
          </div>
        )}
      </div>
    </SignInFrame>
  )
}
