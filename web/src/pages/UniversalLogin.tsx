/**
 * Universal Login: the one hosted sign-in page for every OAuth client.
 *
 * The page runs the `identify` flow (docs/designs/flows-and-contracts.md §1): the address, then whichever method the
 * server's answer allows (password, codes, passkey, SSO, directory), sign-up, the second factor and the end of the
 * sign-in. The flow chooses each next step; the step components draw them (`pages/auth/steps/`), in the frame
 * (`FlowFrame`).
 *
 * What it offers follows the server's public sign-in experience (lib/sign-in-options.ts); the app's name and look
 * come from its branding (lib/branding.ts).
 */
import { useEffect, useMemo, useState } from 'react'
import { identifyFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { useSignInOptions } from '@/pages/auth/useSignInOptions'
import { getOAuthParams, scrubLoginHint, withoutLoginHint } from '@/lib/oauth'
import { signedOutNotice } from '@/lib/returnTo'

export function UniversalLogin() {
  const [parsed] = useState(() => getOAuthParams())
  // The login hint pre-fills the identifier and goes no further: the request the page parks or builds links from has
  // none, and the address bar loses it on load (before the flow writes its first history entry).
  const oauth = useMemo(() => withoutLoginHint(parsed), [parsed])
  useEffect(() => { scrubLoginHint() }, [])
  const [notice] = useState(() => signedOutNotice())
  const config = useSignInOptions()
  const handle = useFlow(identifyFlow, { oauth, identifier: parsed.loginHint, initialError: notice, config, page: 'sign-in' })
  return <FlowFrame handle={handle} />
}
