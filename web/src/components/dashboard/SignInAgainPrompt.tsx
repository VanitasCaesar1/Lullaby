/**
 * The console's "sign in again" prompt. Shown when a console route refuses a session that a new sign-in fixes
 * (`SIGN_IN_AGAIN_EVENT` from `authedFetch`): `403 admin_mfa_sign_in_required`, the administrator's sign-in did not
 * use their second factor, or `401 console_session_required`, the session is not the hosted sign-in's. Nothing on the
 * page works until then, so this is a blocking dialog with one way out: end this session and sign in again, coming
 * back to the same page. The account pages still work, so they are the second way.
 */
import { useState } from 'react'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Spinner } from '@/components/shadcn/spinner'
import { authApi, type SignInAgainReason } from '@/lib/api'
import { currentPath, signInPath } from '@/lib/returnTo'

const COPY: Record<SignInAgainReason, { title: string; body: string }> = {
  second_factor: {
    title: 'Sign in again with your second factor',
    body: 'The console needs a sign-in that used your authenticator app or passkey as well as your password or a code. This session was signed in without it. Sign in again and confirm with your second factor when asked; you come back to this page.',
  },
  console_session: {
    title: 'Sign in again to use the console',
    body: 'The console works only with a sign-in made on this site. Sign in again here; you come back to this page.',
  },
}

export function SignInAgainPrompt({ reason }: { reason: SignInAgainReason }) {
  const [leaving, setLeaving] = useState(false)
  const copy = COPY[reason]

  const signInAgain = async () => {
    setLeaving(true)
    const back = currentPath()
    // End this session first, so the new sign-in starts clean and this cookie (which the console refuses) is gone.
    await authApi.logout().catch(() => undefined)
    window.location.href = signInPath(back, reason)
  }

  return (
    <Dialog open onOpenChange={() => { /* closed only by signing in again or leaving the console */ }}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="text-title-sm font-semibold leading-6">{copy.title}</DialogTitle>
          <DialogDescription className="text-body-sm leading-5">{copy.body}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" disabled={leaving} onClick={() => { window.location.href = '/account/profile' }}>Go to my account</Button>
          <Button disabled={leaving} onClick={signInAgain}>
            {leaving && <Spinner aria-hidden />}
            Sign in again
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
