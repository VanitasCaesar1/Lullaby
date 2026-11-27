import { useEffect, useRef, useState } from 'react'
import { accountApi } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { tr } from '@/lib/i18n'
import { StatusCard, StatusLink } from '@/components/StatusCard'

/**
 * Opened from the email-change link (`/email-change?token=`). The server only accepts it from
 * the account that asked for the change, so this page sits behind the sign-in guard; the token
 * survives the sign-in in the return-to.
 */
export function EmailChangeConfirm({ token }: { token: string }) {
  const [, { refresh }] = useAuth()
  const [status, setStatus] = useState<'loading' | 'success' | 'error'>(token ? 'loading' : 'error')
  const [message, setMessage] = useState(token ? '' : tr('verify_email.incomplete', "This link is incomplete. Open the link from the email again."))
  const sent = useRef(false)

  useEffect(() => {
    if (!token || sent.current) return
    sent.current = true
    accountApi.confirmEmailChange(token)
      .then((res) => {
        setStatus('success')
        setMessage(res?.message || '')
        void refresh()
      })
      .catch((err) => {
        setStatus('error')
        setMessage(err?.message || tr('email_change.expired', "This link has expired or was already used. Ask for the change again."))
      })
  }, [token, refresh])

  return (
    <StatusCard
      status={status}
      title={status === 'loading'
        ? tr('email_change.loading', "Changing your email…")
        : status === 'success' ? tr('email_change.done', "Email changed") : tr('email_change.failed', "Couldn't change your email")}
      message={message}
      action={<StatusLink href="/account/email">{tr('email_change.back', "Back to email settings")}</StatusLink>}
    />
  )
}
