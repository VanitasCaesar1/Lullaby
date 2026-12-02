import { useState } from 'react'
import { ssoReturnFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

/**
 * `/sign-in/sso`: where an organization sign-in comes back to. It runs the `sso-return` flow (flows/ssoReturn.ts,
 * which has the rules): the fragment says what happened (`#h=` a finished sign-in to pick up, `#e=` a refusal with a
 * public code, `#p=` a first-link proof that belongs on the confirm page), the secret leaves the address bar as soon as
 * it is read, and the sign-in ends like any other (`finish`).
 */
export function SsoFinish() {
  const [oauth] = useState(() => getOAuthParams())
  const handle = useFlow(ssoReturnFlow, { oauth, page: 'sign-in' })
  return <FlowFrame handle={handle} />
}
