/**
 * Account recovery (the recovery ladder, POST /recovery/*).
 *
 * For someone who cannot sign in: they prove who they are with a code to the phone or email
 * on the account, or a backup code, then set a new password. An account with an authenticator
 * app or a passkey needs two different ways. With a backup code among them, finishing turns the app
 * off and removes the passkeys at once so they can set them up again. Without one (a code to the
 * phone and a code to the email), the password is reset and the passkeys, app and backup codes are
 * removed 72 hours later unless the owner cancels, which the notices let them do.
 *
 * The server answers the same whether or not the account exists or has that way set up, so
 * the page cannot say "no such account" either.
 *
 * Flow: identifier → choose a way → code → (second way) → new password → done. The `recovery` flow runs it.
 */

import { useState } from 'react'
import { recoveryFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

/** `/recover`. It runs the `recovery` flow from `recovery/identify` (flows/recovery.ts). */
export function RecoverAccount() {
  const [oauth] = useState(() => getOAuthParams())
  const identifier = new URLSearchParams(window.location.search).get('identifier') || ''
  const handle = useFlow(recoveryFlow, { oauth, start: 'recovery/identify', identifier, page: 'recovery' })
  return <FlowFrame handle={handle} />
}
