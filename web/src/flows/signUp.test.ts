/**
 * Sign-up and the MFA policy (the founder's decision, 28 Nov 2026): `POST /register/email/complete` answers with tokens
 * and `mfa_prompt: true` when the global policy asks for a second factor, and the hosted site then shows its skippable
 * passkey nudge (`finish/passkey-nudge`) before it returns. Only an organization that owns the address's domain and
 * requires MFA gets the enrolment challenge before tokens.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_SIGN_IN_OPTIONS } from '@/lib/sign-in-options'
import { newContext, nextFor, signedInTarget } from './engine'
import { FLOWS } from './index'
import type { FlowContext, FlowEnv, StepCall } from './types'

const h = vi.hoisted(() => ({ finishEmailSignup: vi.fn() }))
vi.mock('@/lib/api-helpers', async (original) => ({
  ...(await original<typeof import('@/lib/api-helpers')>()),
  finishEmailSignup: h.finishEmailSignup,
}))

const oauth = { clientId: 'app', redirectUri: 'https://app.example/cb' } as Parameters<typeof newContext>[0]
const env: FlowEnv = { navigate: vi.fn(), leave: vi.fn(), captchaToken: async () => 'tok', retry: false, config: DEFAULT_SIGN_IN_OPTIONS }
const signUp = FLOWS['sign-up']
const codeStep = signUp.steps.find((s) => s.id === 'sign-up/email-code')!
const afterCode = (): FlowContext => ({
  ...newContext(oauth, 'ada@example.com'),
  data: { code: { requestId: 'r1', signupToken: 'sut' }, signup: { name: 'Ada', password: 'Fresh-Password-2!' } },
})

beforeEach(() => vi.clearAllMocks())

describe('sign-up with the global MFA policy', () => {
  it('reaches the passkey nudge when the answer carries mfa_prompt', async () => {
    h.finishEmailSignup.mockResolvedValue({ access_token: 'acc', refresh_token: 'ref', is_new_user: true, mfa_prompt: true })
    const out = await (codeStep.call as StepCall)(afterCode(), { code: '123456' }, env)
    expect(h.finishEmailSignup).toHaveBeenCalledWith('sut', '123456', 'Fresh-Password-2!', 'Ada', 'app')
    expect(out).toMatchObject({ outcome: 'mfa_prompt', tokens: { access: 'acc', refresh: 'ref' } })
    // mfa_prompt ends the flow signed in, and a signed-in context starts with the nudge.
    const next = nextFor(signUp, codeStep, out.outcome)
    expect(next).toEqual({ end: 'signed_in' })
    const target = signedInTarget(FLOWS, { ...afterCode(), tokens: out.tokens as FlowContext['tokens'] })
    expect(target?.step.id).toBe('finish/passkey-nudge')
  })

  it('also finishes signed in, with the nudge, when the policy says nothing', async () => {
    h.finishEmailSignup.mockResolvedValue({ access_token: 'acc', refresh_token: 'ref', is_new_user: true })
    const out = await (codeStep.call as StepCall)(afterCode(), { code: '123456' }, env)
    expect(out.outcome).toBe('ok')
    expect(nextFor(signUp, codeStep, out.outcome)).toEqual({ end: 'signed_in' })
  })

  it('keeps the enrolment challenge before tokens for an organization that requires MFA', async () => {
    h.finishEmailSignup.mockResolvedValue({ requires_mfa: true, enrollment_required: true, mfa_token: 'mt' })
    const out = await (codeStep.call as StepCall)(afterCode(), { code: '123456' }, env)
    expect(out).toMatchObject({ outcome: 'enrollment_required', tokens: { mfa: 'mt' } })
    expect(out.tokens?.access).toBeUndefined()
    expect(nextFor(signUp, codeStep, out.outcome)).toEqual({ end: 'continue', flow: 'mfa', step: 'mfa/enroll' })
  })
})
