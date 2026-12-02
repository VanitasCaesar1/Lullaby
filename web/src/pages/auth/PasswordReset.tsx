import { useState } from 'react'
import { recoveryFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

/**
 * `/password/reset`: asks for the email address and sends the link that chooses a new password. It runs the `recovery`
 * flow from `recovery/email-request`; the answer is the same whether or not the address has an account.
 */
export function PasswordReset() {
  const [oauth] = useState(() => getOAuthParams())
  const email = new URLSearchParams(window.location.search).get('email') || ''
  const handle = useFlow(recoveryFlow, { oauth, start: 'recovery/email-request', identifier: email, page: 'recovery' })
  return <FlowFrame handle={handle} />
}
