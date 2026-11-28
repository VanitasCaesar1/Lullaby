/**
 * `device`: the page a device's code is entered on (`/device`, RFC 8628). The page makes sure someone is signed in
 * (approving a device needs a person) and keeps the code in its address, so a refresh finds it again.
 * - `device/code`: the code the person typed (or the link carried) is looked up with `GET /device/status`;
 * - `device/approve`: Allow or Deny, posted to `POST /device/authorize` (the access token renewed once if it expired);
 *   a refused session sends the person to sign in and back here with the code in the address;
 * - `device/connected` and `device/denied`: what happened, with nothing more to do.
 */
import {
  DeviceApproveStep, DeviceCodeStep, DeviceConnectedStep, DeviceDeniedStep,
} from '@/pages/auth/steps/DeviceStep'
import { authedFetch } from '@/lib/api'
import { tr } from '@/lib/i18n'
import { signInPath } from '@/lib/returnTo'
import type { FlowData, FlowDefinition, StepCall } from './types'

const lookup: StepCall = async (_ctx, input) => {
  const code = (input as { code: string }).code
  const res = await fetch(`${window.location.origin}/device/status?user_code=${encodeURIComponent(code)}`)
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.error_description || data.error || tr('device.invalid_code', "Couldn't find that code. Check the code on your device and try again."))
  return { outcome: 'ok', identifier: code, data: { deviceApp: data as FlowData['deviceApp'] } }
}

const approve: StepCall = async (ctx, input, env) => {
  const action = (input as { action: 'allow' | 'deny' }).action
  // authedFetch renews an expired access token once before giving up.
  const res = await authedFetch('/device/authorize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ user_code: ctx.identifier, action }),
  })
  if (res.status === 401) {
    // The session is gone: sign in and come back with the code in the address.
    env.leave(signInPath(`/device?code=${encodeURIComponent(ctx.identifier ?? '')}`))
    return { outcome: 'view:sign-in' }
  }
  if (res.ok) return { outcome: action === 'allow' ? 'ok' : 'view:denied' }
  const data = await res.json().catch(() => ({}))
  throw new Error(data.error_description || data.error || tr('device.could_not_complete', "Couldn't connect your device. Try again."))
}

const CODE = { goTo: 'device/code' }

export const deviceFlow: FlowDefinition = {
  id: 'device',
  page: 'device',
  start: 'device/code',
  defaults: {},
  steps: [
    {
      id: 'device/code', component: DeviceCodeStep, call: lookup, routes: ['GET /device/status'],
      on: { ok: { step: 'device/approve' } }, resumable: true, lostState: CODE,
      exceptions: import.meta.env.PROD ? undefined : { 'A code the server does not know': 'Stay; the server\'s words, or "Couldn\'t find that code", and the code stays in the field.' },
    },
    {
      id: 'device/approve', component: DeviceApproveStep, call: approve, routes: ['POST /device/authorize'],
      on: { ok: { step: 'device/connected' }, 'view:denied': { step: 'device/denied' } }, resumable: false, lostState: CODE,
      exceptions: import.meta.env.PROD ? undefined : { 'Refused (401)': 'Leaves to sign in, and comes back to `/device?code=` with the code.' },
    },
    { id: 'device/connected', component: DeviceConnectedStep, routes: [], on: {}, resumable: false, lostState: CODE },
    { id: 'device/denied', component: DeviceDeniedStep, routes: [], on: {}, resumable: false, lostState: CODE },
  ],
}
