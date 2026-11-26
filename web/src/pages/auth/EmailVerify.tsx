import { useState, useEffect, useRef } from 'react'
import { apiPost, friendlyError } from '@/lib/api-helpers'
import { useAuth } from '@/lib/auth'
import { StatusCard, StatusLink } from '@/components/StatusCard'

interface EmailVerifyProps {
  token: string
}

/**
 * Opened from the verification email (`/verify-email?token=`, or the older
 * `/email/verify/:token`). The token is single use, so it is sent once per page load.
 */
export function EmailVerify({ token }: EmailVerifyProps) {
  const [status, setStatus] = useState<'loading' | 'success' | 'error'>(token ? 'loading' : 'error')
  const [message, setMessage] = useState(token ? '' : 'This verification link is incomplete. Open the link from the email again.')
  const sent = useRef(false)

  useEffect(() => {
    if (!token || sent.current) return
    sent.current = true
    apiPost(`/email/verify/${encodeURIComponent(token)}`, {})
      .then(() => {
        setStatus('success')
        setMessage('Your email address is verified.')
      })
      .catch((err) => {
        setStatus('error')
        setMessage(friendlyError(err))
      })
  }, [token])

  const [{ authenticated: signedIn }] = useAuth()
  return (
    <StatusCard
      status={status}
      title={status === 'loading' ? 'Verifying your email…' : status === 'success' ? 'Email verified' : 'Verification failed'}
      message={message}
      action={signedIn
        ? <StatusLink href="/account/profile">Go to my account</StatusLink>
        : <StatusLink href="/universal-login">Sign in</StatusLink>}
    />
  )
}
