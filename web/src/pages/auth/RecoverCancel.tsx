import { useState } from 'react'
import { recoveryFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

/**
 * "This was not me": the link in the notices of an account recovery (`/recover/cancel?token=`).
 *
 * Someone asked to recover the account, or recovered it and put the removal of its passkeys, authenticator app and
 * backup codes on a 72-hour hold. The page asks for one press, then `POST /recovery/hold/cancel` closes every open
 * recovery and the hold. It is a button, not a request on load: mail scanners open links.
 */
export function RecoverCancel({ token }: { token: string }) {
  const [oauth] = useState(() => getOAuthParams())
  const handle = useFlow(recoveryFlow, { oauth, start: 'recovery/cancel', data: { recovery: { cancelToken: token || undefined } }, page: 'recovery' })
  return <FlowFrame handle={handle} />
}

/**
 * The route element: reads the token from the address once, then takes it out of the address bar (and so out of the
 * history and any later referrer) with `history.replaceState`. The server also sends `Referrer-Policy: no-referrer`
 * for this page.
 */
export function RecoverCancelRoute() {
  const [token] = useState(() => {
    const read = new URLSearchParams(window.location.search).get('token') ?? ''
    // Out of the address before the flow writes its first history entry.
    if (window.location.search || window.location.hash) window.history.replaceState(window.history.state, '', window.location.pathname)
    return read
  })
  return <RecoverCancel token={token} />
}
