import { useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { StatusCard, StatusLink } from '@/components/StatusCard'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { apiPost, friendlyError } from '@/lib/api-helpers'
import { StepHeader } from '@/pages/auth/signin-parts'

/**
 * "This was not me": the link in the notices of an account recovery (`/recover/cancel?token=`).
 *
 * Someone asked to recover the account, or recovered it and put the removal of its passkeys, authenticator app and
 * backup codes on a 72-hour hold. The page asks for one press, then `POST /recovery/hold/cancel` closes every open
 * recovery and the hold. It is a button, not a request on load: mail scanners open links.
 */
export function RecoverCancel({ token }: { token: string }) {
  const [state, setState] = useState<'ask' | 'done' | 'error'>(token ? 'ask' : 'error')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(token ? '' : 'This link is incomplete. Open the link from the email again.')

  if (state === 'done') {
    return (
      <StatusCard
        status="success"
        title="Recovery cancelled"
        message="Nobody can recover your account with that request now, and your passkeys and authenticator app stay. Change your password if you think someone knows it."
        action={<StatusLink href="/login">Sign in</StatusLink>}
      />
    )
  }
  if (state === 'error' && !token) {
    return <StatusCard status="error" title="Link incomplete" message={error} action={<StatusLink href="/login">Sign in</StatusLink>} />
  }

  const cancel = async () => {
    setPending(true)
    setError('')
    try {
      await apiPost('/recovery/hold/cancel', { token })
      setState('done')
    } catch (err) {
      setError(friendlyError(err))
    } finally {
      setPending(false)
    }
  }

  return (
    <SignInFrame>
      <StepHeader title="Was this not you?">
        Someone asked to recover your account, or recovered it. Cancel it and nothing about your sign-in methods
        changes.
      </StepHeader>
      <ErrorMessage error={error} />
      <Button type="button" className="w-full" disabled={pending} onClick={() => void cancel()}>
        {pending ? 'Cancelling…' : 'Cancel the recovery'}
      </Button>
    </SignInFrame>
  )
}

/**
 * The route element: reads the token from the address once, then takes it out of the address bar (and so out of the
 * history and any later referrer) with `history.replaceState`. The server also sends `Referrer-Policy: no-referrer`
 * for this page.
 */
export function RecoverCancelRoute() {
  const [token] = useState(() => new URLSearchParams(window.location.search).get('token') ?? '')
  useEffect(() => {
    if (window.location.search || window.location.hash) window.history.replaceState(window.history.state, '', window.location.pathname)
  }, [])
  return <RecoverCancel token={token} />
}
