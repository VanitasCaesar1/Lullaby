import { useEffect, useRef, useState } from 'react'
import { accountApi } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { StatusCard, StatusLink } from '@/components/StatusCard'

/**
 * Opened from the email-change link (`/email-change?token=`). The server only accepts it from
 * the account that asked for the change, so this page sits behind the sign-in guard; the token
 * survives the sign-in in the return-to.
 */
export function EmailChangeConfirm({ token }: { token: string }) {
  const [, { refresh }] = useAuth()
  const [status, setStatus] = useState<'loading' | 'success' | 'error'>(token ? 'loading' : 'error')
  const [message, setMessage] = useState(token ? '' : 'This link is incomplete. Open the link from the email again.')
  const sent = useRef(false)

  useEffect(() => {
    if (!token || sent.current) return
    sent.current = true
    accountApi.confirmEmailChange(token)
      .then((res) => {
        setStatus('success')
        setMessage(res?.message || 'Your email address has been changed.')
        void refresh()
      })
      .catch((err) => {
        setStatus('error')
        setMessage(err?.message || 'This link has expired or was already used. Ask for the change again.')
      })
  }, [token, refresh])

  return (
    <StatusCard
      status={status}
      title={status === 'loading' ? 'Changing your email…' : status === 'success' ? 'Email changed' : 'Email not changed'}
      message={message}
      action={<StatusLink href="/account/email">Back to email settings</StatusLink>}
    />
  )
}
