import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { XCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Spinner } from '@/components/shadcn/spinner'
import { IconBadge, StepHeader, TextLink } from '@/pages/auth/signin-parts'
import { startWebSession } from '@/lib/api'
import { postSignInPath } from '@/lib/returnTo'
import { completeOAuthFlow, followOAuthResult, isOAuthFlow } from '@/lib/oauth'
import { forgetOAuthState, friendlyError, redirectIfSsoRequired, recallOAuthState, verifyMagicLink, type MagicLinkVerifyResponse } from '@/lib/api-helpers'

interface MagicLinkProps {
  token: string
}

/**
 * Landing page of the emailed sign-in link (`/magic/:token`). Posts the token to
 * /magic-link/verify, then finishes like Universal Login: with the OAuth request parked by
 * the page that sent the link it completes that flow; without one it signs in to the account.
 */
export function MagicLink({ token }: MagicLinkProps) {
  const navigate = useNavigate()
  const [error, setError] = useState('')
  // The token works once and StrictMode runs effects twice in development.
  const started = useRef(false)

  useEffect(() => {
    if (started.current) return
    started.current = true

    async function run() {
      const oauth = recallOAuthState()
      const answer = await verifyMagicLink(token, oauth?.clientId)
      // This page has no step for the authenticator code; the sign-in page does.
      if ('requires_mfa' in answer && answer.requires_mfa) {
        throw new Error(answer.enrollment_required
          ? 'Your account must have 2-step verification. Go back and sign in with a code or your password; you will be asked to set it up.'
          : 'This account uses an authenticator app. Go back and sign in with a code or your password; you will be asked for the app code next.')
      }
      const res = answer as MagicLinkVerifyResponse
      if (oauth && isOAuthFlow(oauth)) {
        const redirectUrl = await completeOAuthFlow(res.access_token, oauth)
        forgetOAuthState()
        // A consent page is opened in the app with this sign-in's access token in memory (lib/oauth.ts).
        followOAuthResult(redirectUrl, res.access_token, navigate)
        return
      }
      await startWebSession(res.access_token, res.refresh_token)
      window.location.href = postSignInPath()
    }

    run().catch((err) => {
      setError(friendlyError(err))
      redirectIfSsoRequired(err, recallOAuthState() ?? undefined)
    })
  }, [token, navigate])

  return (
    <SignInFrame>
      <div className="text-center">
        {!error && (
          <div className="py-8" role="status" aria-live="polite">
            <div className="mb-4 flex justify-center"><Spinner className="size-8" /></div>
            <p className="m-0 text-[15px] text-[var(--soft-ink-2)]">Signing you in...</p>
          </div>
        )}

        {error && (
          <div role="alert">
            <IconBadge tone="error"><XCircle /></IconBadge>
            <StepHeader title="Could not sign you in" className="mb-6">{error}</StepHeader>
            <TextLink href="/universal-login">Back to sign in</TextLink>
          </div>
        )}
      </div>
    </SignInFrame>
  )
}
