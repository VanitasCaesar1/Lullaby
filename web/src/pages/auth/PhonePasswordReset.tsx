import { useState } from 'react'
import { recoveryFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

/**
 * `/reset-password`: the password reset for someone who signs in with a phone number: enter the phone, then the code
 * texted to it, then the new password. It runs the `recovery` flow from `recovery/phone-number`.
 */
export function PhonePasswordReset() {
  const [oauth] = useState(() => getOAuthParams())
  const phone = new URLSearchParams(window.location.search).get('phone') || ''
  const handle = useFlow(recoveryFlow, { oauth, start: 'recovery/phone-number', identifier: phone, page: 'recovery' })
  return <FlowFrame handle={handle} />
}
