import { useState, useEffect, useRef } from 'react'
import { apiPost } from '@/lib/api-helpers'
import { useAuth } from '@/lib/auth'
import { tr } from '@/lib/i18n'
import { StatusCard, StatusLink } from '@/components/StatusCard'
import { describeError } from '@/lib/errors'

interface EmailVerifyProps {
  token: string
}

/**
 * Opened from the verification email (`/verify-email?token=`, or the older
 * `/email/verify/:token`). The token is single use, so it is sent once per page load.
 */
export function EmailVerify({ token }: EmailVerifyProps) {
  const [status, setStatus] = useState<'loading' | 'success' | 'error'>(token ? 'loading' : 'error')
  const [message, setMessage] = useState(token ? '' : tr('verify_email.incomplete', "This link is incomplete. Open the link from the email again."))
  const sent = useRef(false)

  useEffect(() => {
    if (!token || sent.current) return
    sent.current = true
    apiPost(`/email/verify/${encodeURIComponent(token)}`, {})
      .then(() => {
        setStatus('success')
        setMessage('')
      })
      .catch((err) => {
        setStatus('error')
        setMessage(describeError(err))
      })
  }, [token])

  const [{ authenticated: signedIn }] = useAuth()
  return (
    <StatusCard page="sign-up"
      status={status}
      title={status === 'loading'
        ? tr('verify_email.loading', "Verifying your email…")
        : status === 'success' ? tr('verify_email.done', "Email verified") : tr('verify_email.failed', "Couldn't verify your email")}
      message={message}
      action={signedIn
        ? <StatusLink href="/account/profile">{tr('common.my_account', "Go to my account")}</StatusLink>
        : <StatusLink href="/universal-login">{tr('ul.sign_in', "Sign in")}</StatusLink>}
    />
  )
}
