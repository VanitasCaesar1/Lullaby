import { useEffect, useState } from 'react'
import { deviceFlow } from '@/flows'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { useAuth } from '@/lib/auth'
import { getOAuthParams } from '@/lib/oauth'
import { currentPath, signInPath } from '@/lib/returnTo'

/**
 * `/device`: the page a device's code is entered on (RFC 8628). It runs the `device` flow (flows/device.ts): the person
 * enters the code shown on the device (or arrives with it in the address), approves or denies, and the device's poll gets
 * the answer.
 */
export function DevicePage() {
  const [oauth] = useState(() => getOAuthParams())
  // The code the device's link carries, upper case and with no dash.
  const [prefilled] = useState(() => new URLSearchParams(window.location.search).get('code')?.replace(/-/g, '').toUpperCase().slice(0, 8) ?? '')
  const handle = useFlow(deviceFlow, { oauth, identifier: prefilled, page: 'device' })

  // Approving a device needs a signed-in person. Ask for the sign-in first and come back to this
  // page with the code still in the URL, rather than after the person has typed it and lost it.
  const [auth] = useAuth()
  useEffect(() => {
    if (!auth.loading && !auth.authenticated) window.location.replace(signInPath(currentPath()))
  }, [auth.loading, auth.authenticated])

  return <FlowFrame handle={handle} />
}
