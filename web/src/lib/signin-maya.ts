import type { FrameMaya } from '@/components/auth/SignInFrame'

/*
 * Maya on the hosted sign-in card, as on treato-clinic's (src/lib/login/maya.ts) and the apps' sign-in stage: she
 * greets, watches the field as it fills (her eyes follow it), points when it is complete, thinks while a request
 * runs, covers her eyes for a password and says in plain words that something went wrong. Pure: the page passes
 * what it already knows and gets her pose, line and gaze. Lines are about the step, never about a particular app.
 */

export interface SignInMayaInput {
  step: string
  loading: boolean
  hasError: boolean
  identifier: string
  identifierType: 'phone' | 'email' | 'both'
  codeLength: number
}

/** Eyes along the field as it fills: 0 looks left, 1 looks right (the apps' caret follow). */
const follow = (fill: number) => ({ x: -30 + 60 * Math.min(1, Math.max(0, fill)), y: 14 })

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/

export function signInMaya(s: SignInMayaInput): FrameMaya {
  if (s.loading) return { state: 'thinking', line: 'Checking…' }
  switch (s.step) {
    case 'password':
    case 'change-password':
      return s.hasError ? { state: 'peeking', line: 'That didn’t work. Try again.' } : { state: 'covering', line: 'I’m not looking!' }
    case 'otp':
      if (s.hasError) return { state: 'surprised', line: 'That code didn’t match. Try again.' }
      if (s.codeLength >= 6) return { state: 'nod', line: 'Got it.' }
      return { state: 'listening', line: 'Your code is on its way.', look: follow(s.codeLength / 6) }
    case 'mfa-totp':
    case 'mfa-backup':
    case 'enroll_mfa':
      return s.hasError ? { state: 'surprised', line: 'That didn’t match. Try again.' } : { state: 'focused', line: 'One more step to keep you safe.' }
    case 'passkey':
      return { state: 'pointing', line: 'Use your passkey.' }
    case 'identify': {
      if (s.hasError) return { state: 'surprised', line: 'Let’s check that and try again.' }
      const id = s.identifier.trim()
      const noun = s.identifierType === 'email' ? 'email' : s.identifierType === 'phone' ? 'mobile number' : 'mobile number or email'
      if (!id) return { state: 'hello', line: `Hi! Your ${noun}, please.` }
      const digits = id.replace(/\D/g, '')
      const done = s.identifierType === 'email' ? EMAIL.test(id) : digits.length >= 10 || EMAIL.test(id)
      if (done) return { state: 'pointing', line: 'That’s it. Tap Continue.' }
      return { state: 'listening', line: `Hi! Your ${noun}, please.`, look: follow(id.length / (id.includes('@') ? 28 : 10)) }
    }
    default:
      return s.hasError ? { state: 'surprised' } : { state: 'calm' }
  }
}
