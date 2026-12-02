import { useState } from 'react'
import { recoveryFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

interface PasswordResetCompleteProps {
  token: string
}

/**
 * `/password/reset/:token`: the page the emailed link opens, to choose a new password. It runs the `recovery` flow from
 * `recovery/email-password`; the token is in the address, so a refresh shows the form again.
 */
export function PasswordResetComplete({ token }: PasswordResetCompleteProps) {
  const [oauth] = useState(() => getOAuthParams())
  const handle = useFlow(recoveryFlow, { oauth, start: 'recovery/email-password', data: { linkToken: token }, page: 'recovery' })
  return <FlowFrame handle={handle} />
}
