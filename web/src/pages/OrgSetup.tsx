import { useEffect, useState } from 'react'
import { orgSetupFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'
import { parseSetupFragment, scrubbedUrl } from '@/lib/setupLink'

/**
 * `/org-setup#t=<token>` (and `/org-setup/test` on the way back from the identity provider): the portal an
 * organization's IT contact reaches from an emailed link, with no account here. It runs the `org-setup` flow
 * (flows/orgSetup.ts). The token is read from the fragment, dropped from the address bar at once and kept in memory only
 * until the emailed code is verified; after that the `__Host-lullaby_setup` cookie is the session and the page keeps
 * nothing secret.
 *
 * Nothing here goes live. Everything the contact saves is a draft that an owner approves with a passkey or
 * authenticator app; the page says so where it matters.
 */
export function OrgSetup() {
  const [oauth] = useState(() => getOAuthParams())
  // The token is read once, and the fragment is gone from the bar before anything else is shown.
  const [token] = useState(() => parseSetupFragment(window.location.hash))
  const handle = useFlow(orgSetupFlow, { oauth, data: { setup: { token: token ?? undefined } }, page: 'org-setup' })
  useEffect(() => {
    // The router's own entry state stays; only the fragment goes.
    window.history.replaceState(window.history.state, '', scrubbedUrl(window.location))
  }, [])
  return <FlowFrame handle={handle} />
}

export default OrgSetup
