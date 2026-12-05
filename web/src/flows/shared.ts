/**
 * What every flow definition repeats: the lost-state target and the outcomes every flow answers the same way.
 */
import { LOST_STATE_NOTICE } from './engine'
import type { FlowDefinition, Next, StepDefinition } from './types'

// `exceptions` (and nothing else) is text for the generated reference, `site/content/docs/reference/flows.mdx`. Each one is written
// `import.meta.env.PROD ? undefined : { ... }`, so the production build drops it and it does not count against the
// flow code's 8 KB (`scripts/check-flow-size.mjs`); the generator and the tests load the definitions unbuilt and see it.

/** Where a step that cannot be restored goes: identify, with the existing notice (`ul.too_long_sign_in_again`). */
export const LOST: StepDefinition['lostState'] = { goTo: 'identify/identifier', notice: LOST_STATE_NOTICE }

const MFA: Record<string, Next> = {
  requires_mfa: { end: 'continue', flow: 'mfa', step: 'mfa/challenge' },
  enrollment_required: { end: 'continue', flow: 'mfa', step: 'mfa/enroll' },
}

/**
 * The flow default for a sign-in answer: tokens end in `finishSignIn`, the second factor continues into `mfa`, and a
 * new password owed goes to the change-password step. `sso_required` leaves for the organization's sign-in.
 */
export function signInDefaults(passwordChange: Next): FlowDefinition['defaults'] {
  return {
    ok: { end: 'signed_in' },
    mfa_prompt: { end: 'signed_in' },
    ...MFA,
    password_change_required: passwordChange,
    sso_required: { end: 'redirected' },
  }
}

/** `password_change_required` from outside the sign-in flow enters it at its change-password step. */
export const TO_CHANGE_PASSWORD: Next = { end: 'continue', flow: 'sign-in', step: 'sign-in/change-password' }
