import { useState } from 'react'
import { magicLinkFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { useSignInOptions } from '@/pages/auth/useSignInOptions'
import { getOAuthParams } from '@/lib/oauth'

interface MagicLinkProps {
  token: string
}

/**
 * Landing page of the emailed sign-in link (`/magic/:token`). It runs the `magic-link` flow: the token is posted to
 * /magic-link/verify and leaves the address, and the sign-in finishes like any other (the second factor, the terms the
 * app asks for, the app's request that the page which sent the link parked). Opened in a browser that did not ask for
 * the link, it says to go back to the device where the sign-in started.
 */
export function MagicLink({ token }: MagicLinkProps) {
  const [oauth] = useState(() => getOAuthParams())
  const config = useSignInOptions()
  const handle = useFlow(magicLinkFlow, { oauth, data: { linkToken: token }, config, page: 'magic-link' })
  return <FlowFrame handle={handle} />
}
