// Mock data for the Wave 2 console security and analytics screens (second factor, step-up, Analytics).
// Shapes follow src/lib/api/console.ts. The harness does not pass the query string to the mocks, so the analytics
// answers are always the last 30 days ending today.
import { VISUAL_NOW } from './clock.mjs'
const ok = (body) => ({ status: 200, body })
const DAY = 86_400_000
const iso = (t) => new Date(t).toISOString().slice(0, 10)
const today = VISUAL_NOW
const days = Array.from({ length: 30 }, (_, i) => iso(today - (29 - i) * DAY))
// A deterministic wobble so the charts have a shape without a random number.
const wave = (i, base, amp, phase = 0) => Math.max(0, Math.round(base + amp * Math.sin((i + phase) / 2.6) + ((i * 7 + phase) % 5) - 2))
const weekend = (i) => (new Date(today - (29 - i) * DAY).getUTCDay() % 6 === 0 ? 0.55 : 1)

const signups = days.map((date, i) => ({ date, count: Math.round(wave(i, 9, 4) * weekend(i)) }))
const activeDaily = days.map((date, i) => ({ date, count: Math.round(wave(i, 140, 30, 3) * weekend(i)) }))
const signInDays = days.map((date, i) => {
  const success = Math.round(wave(i, 210, 40, 1) * weekend(i))
  return { date, success, failure: Math.round(success * (0.06 + (i % 6) * 0.012)) }
})
const methodShare = [['phone_otp', 0.52, 0.07], ['password', 0.22, 0.16], ['email_otp', 0.1, 0.05], ['passkey', 0.09, 0.02], ['sso', 0.05, 0.01], ['unknown', 0.02, 0.1]]
const totals = signInDays.reduce((t, d) => ({ success: t.success + d.success, failure: t.failure + d.failure }), { success: 0, failure: 0 })
const methods = methodShare
  .map(([method, share, fail]) => ({ method, success: Math.round(totals.success * share), failure: Math.round(totals.failure * (fail / 0.43)) }))
  .sort((a, b) => b.success + b.failure - (a.success + a.failure))

let users = 3120
let withMfa = 1010
let withTotp = 640
let withPasskey = 470
const mfaSeries = days.map((date, i) => {
  const newTotp = wave(i, 3, 2, 2)
  const newPasskey = wave(i, 2, 2, 5)
  const newWith = Math.max(newTotp, newPasskey) + (i % 3 === 0 ? 1 : 0)
  users += signups[i].count
  withMfa += newWith
  withTotp += newTotp
  withPasskey += newPasskey
  return {
    date, new_with_mfa: newWith, new_totp: newTotp, new_passkey: newPasskey,
    users, with_mfa: withMfa, with_totp: withTotp, with_passkey: withPasskey,
    adoption_rate: Math.round((withMfa / users) * 1000) / 10,
  }
})

export const w2cRoutes = [
  ['GET', /^\/admin\/analytics\/signups$/, () => ok({ from: days[0], to: days[29], total: signups.reduce((s, d) => s + d.count, 0), series: signups })],
  ['GET', /^\/admin\/analytics\/active-users$/, () => ok({ from: days[0], to: days[29], granularity: 'day', series: activeDaily, latest: { dau: activeDaily[29].count, mau: 1840 } })],
  ['GET', /^\/admin\/analytics\/sign-ins$/, () => ok({ from: days[0], to: days[29], totals, days: signInDays, methods, rows: [] })],
  ['GET', /^\/admin\/analytics\/mfa$/, () => ok({
    from: days[0], to: days[29],
    current: { users, with_mfa: withMfa, with_totp: withTotp, with_passkey: withPasskey, adoption_rate: Math.round((withMfa / users) * 1000) / 10 },
    series: mfaSeries,
  })],
  ['POST', /^\/account\/step-up\/otp$/, () => ok({ request_id: 'req-1', channel: 'sms', destination_hint: '••••••0011', message: 'Code sent' })],
  ['POST', /^\/account\/step-up$/, () => ({ status: 201, body: { proof_token: 'spt_mock', purpose: 'console_secret_rotate', expires_in: 300 } })],
]
