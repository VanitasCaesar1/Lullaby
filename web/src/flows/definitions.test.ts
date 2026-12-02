import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { PAGE_IDS } from '@/lib/pages'
import { edges, findStep, continueTarget, historyState, readHistoryState, restoreFrom, signedInTarget, newContext, LOST_STATE_NOTICE } from './engine'
import { FLOW_LIST, FLOWS } from './index'
import { routeIdentify } from './identify'
import { isRoutingOutcome, STANDARD_OUTCOMES, type FlowDefinition } from './types'
import type { IdentifyResponse } from '@/lib/api-helpers'

/** The error codes of `contracts/errors.json`: the only server words an outcome may name. */
const CODES = new Set(
  (JSON.parse(readFileSync(resolve(__dirname, '..', '..', '..', 'contracts', 'errors.json'), 'utf8')) as { code: string }[]).map((c) => c.code),
)

const DEFINITION_FILES = ['identify', 'signIn', 'signUp', 'mfa', 'magicLink', 'ssoReturn', 'invitation', 'finishSignIn', 'recovery', 'consent', 'device', 'orgSetup']

describe('the definition files', () => {
  it('are found (a wrong glob in vitest.config.ts would find none, and fail here)', () => {
    const found = Object.keys(import.meta.glob('./*.ts'))
      .map((p) => p.replace(/^\.\//, '').replace(/\.ts$/, ''))
      .filter((n) => DEFINITION_FILES.includes(n))
      .sort()
    expect(found).toEqual([...DEFINITION_FILES].sort())
    expect(FLOW_LIST.map((f) => f.id)).toEqual(['identify', 'sign-in', 'sign-up', 'mfa', 'magic-link', 'sso-return', 'invitation', 'finish', 'recovery', 'consent', 'device', 'org-setup'])
  })
})

const allSteps = FLOW_LIST.flatMap((flow) => flow.steps.map((step) => ({ flow, step })))

describe('every outcome leads to a declared step or ending', () => {
  it('step ids are unique and belong to their flow\'s family', () => {
    const ids = allSteps.map((s) => s.step.id)
    expect(new Set(ids).size).toBe(ids.length)
    for (const { step } of allSteps) expect(step.id, step.id).toMatch(/^[a-z-]+\/[a-z-]+$/)
  })

  it('each target names a step that exists, or an ending that can run', () => {
    for (const flow of FLOW_LIST) {
      for (const step of flow.steps) {
        for (const [outcome, next] of edges(flow, step)) {
          const where = `${step.id} on ${outcome}`
          if ('end' in next) {
            if (next.end === 'continue') expect(continueTarget(FLOWS, next), where).not.toBeNull()
            if (next.end === 'signed_in') expect(FLOWS.finish?.needsToken, where).toBe(true)
          } else {
            expect(findStep(FLOWS, next.step), where).not.toBeNull()
          }
        }
        expect(findStep(FLOWS, step.lostState.goTo), `${step.id} lost state`).not.toBeNull()
      }
      expect(flow.steps.some((s) => s.id === flow.start), `${flow.id} start`).toBe(true)
    }
  })

  it('every outcome a step maps is a standard one, a routing one, or a code from contracts/errors.json', () => {
    for (const flow of FLOW_LIST) {
      const keys = [...Object.keys(flow.defaults), ...flow.steps.flatMap((s) => Object.keys(s.on))]
      for (const key of keys) {
        const known = (STANDARD_OUTCOMES as readonly string[]).includes(key) || isRoutingOutcome(key) || CODES.has(key)
        expect(known, `${flow.id}: ${key}`).toBe(true)
      }
    }
  })

  it('a step with a call or an enter names the routes it uses', () => {
    for (const { step } of allSteps) {
      if (step.call || step.enter) {
        // A step that only routes (the magic-link waiting step, the portal confirm, the texted reset's code, which travels
        // with the new password) calls nothing.
        if (step.routes.length === 0) expect(['sign-in/magic-link-sent', 'sso-return/confirm', 'recovery/phone-code'], step.id).toContain(step.id)
        for (const route of step.routes) expect(route, step.id).toMatch(/^(GET|POST|PUT|DELETE) \/\S+$/)
      }
    }
  })

  it('every flow has a public page id, except finish, which takes the calling page\'s', () => {
    for (const flow of FLOW_LIST) {
      if (flow.id === 'finish') expect(flow.page).toBeUndefined()
      else expect(PAGE_IDS as readonly string[], flow.id).toContain(flow.page)
    }
  })
})

describe('no step is unreachable', () => {
  it('every step can be reached from a page that starts a flow, by outcomes and endings', () => {
    // Where a page starts one: identify (UniversalLogin), the emailed link, the SSO return, the invitation, the consent,
    // device and setup pages, and each of the five recovery pages (a flow's `entries`).
    const roots = ['identify', 'magic-link', 'sso-return', 'invitation', 'consent', 'device', 'org-setup', 'recovery']
      .flatMap((id) => [FLOWS[id].start, ...(FLOWS[id].entries ?? [])])
    const seen = new Set<string>()
    const walk = (stepId: string) => {
      if (seen.has(stepId)) return
      seen.add(stepId)
      const at = findStep(FLOWS, stepId)!
      for (const [, next] of edges(at.flow, at.step)) {
        if (!('end' in next)) walk(next.step)
        else if (next.end === 'continue') walk((continueTarget(FLOWS, next) ?? at).step.id)
        else if (next.end === 'signed_in') walk(FLOWS.finish.start)
      }
    }
    roots.forEach(walk)
    const missing = allSteps.map((s) => s.step.id).filter((id) => !seen.has(id))
    expect(missing).toEqual([])
  })
})

describe('finishSignIn', () => {
  const oauth = { clientId: 'app', redirectUri: 'https://app.example/cb' } as Parameters<typeof newContext>[0]

  it('never starts without an access token', () => {
    const ctx = newContext(oauth)
    expect(FLOWS.finish.needsToken).toBe(true)
    expect(signedInTarget(FLOWS, ctx)).toBeNull()
    expect(signedInTarget(FLOWS, { ...ctx, tokens: { mfa: 'a second-factor token is not an access token' } })).toBeNull()
    expect(signedInTarget(FLOWS, { ...ctx, tokens: { access: 'token' } })?.step.id).toBe('finish/passkey-nudge')
  })

  it('is entered only through `signed_in`: no other flow names one of its steps', () => {
    for (const { flow, step } of allSteps) {
      if (flow.id === 'finish') continue
      for (const [outcome, next] of edges(flow, step)) {
        const target = 'end' in next ? (next.end === 'continue' ? next.flow : '') : (findStep(FLOWS, next.step)?.flow.id ?? '')
        expect(target, `${step.id} on ${outcome}`).not.toBe('finish')
      }
    }
  })

  it('shows terms only when the return is refused with terms_required, and makes no pre-check', () => {
    const steps = Object.fromEntries(FLOWS.finish.steps.map((s) => [s.id, s]))
    expect(steps['finish/return'].on.terms_required).toEqual({ step: 'finish/terms' })
    // Nothing leads to the terms step but that refusal.
    const into = allSteps.filter(({ flow, step }) => edges(flow, step).some(([, n]) => !('end' in n) && n.step === 'finish/terms'))
    expect(into.map((s) => s.step.id)).toEqual(['finish/return'])
    expect(steps['finish/passkey-nudge'].on.ok).toEqual({ step: 'finish/return' })
    expect(steps['finish/terms'].on.ok).toEqual({ step: 'finish/return' })
  })
})

describe('what survives a refresh', () => {
  it('only identify, the waiting steps and the first step of a page that needs nothing but what the person types are resumable', () => {
    const resumable = allSteps.filter((s) => s.step.resumable).map((s) => s.step.id).sort()
    expect(resumable).toEqual([
      'device/code', 'identify/identifier', 'invitation/accept', 'recovery/email-password', 'recovery/email-request',
      'recovery/identify', 'recovery/phone-number', 'sign-in/magic-link-sent',
    ])
  })

  it('every other step\'s lost state is a step that needs nothing the page lost', () => {
    for (const { step } of allSteps) {
      if (step.resumable) continue
      const target = findStep(FLOWS, step.lostState.goTo)!.step
      // Identify, or the step that starts again from what the address still holds (the link, the handoff, the code, the
      // reset link's token, the app's request) or from nothing (the setup portal reads its cookie).
      expect([
        'identify/identifier', 'magic-link/verify', 'sso-return/finish', 'invitation/accept', 'recovery/email-request',
        'recovery/email-password', 'recovery/phone-number', 'recovery/identify', 'recovery/cancel', 'consent/load',
        'device/code', 'org-setup/open',
      ], step.id).toContain(target.id)
    }
  })

  it('a screen step that cannot be restored goes to identify with the existing notice', () => {
    for (const { step } of allSteps) {
      if (step.resumable || step.lostState.goTo !== 'identify/identifier') continue
      expect(step.lostState.notice, step.id).toBe(LOST_STATE_NOTICE)
    }
    expect(LOST_STATE_NOTICE).toBe('ul.too_long_sign_in_again')
  })
})

describe('captcha', () => {
  it('is set on the steps the server gates (CAPTCHA_STEPS before the flows)', () => {
    const gated = allSteps.filter((s) => s.step.captcha).map((s) => s.step.id).sort()
    expect(gated).toEqual([
      'identify/identifier', 'recovery/choose', 'recovery/code', 'recovery/email-request', 'recovery/identify',
      'recovery/phone-number', 'sign-in/change-password', 'sign-in/email-code', 'sign-in/password', 'sign-in/phone-password',
      'sign-in/sms-code', 'sign-up/email-code', 'sign-up/password',
    ])
  })
})

describe('history state', () => {
  const state = (flow: FlowDefinition, id: string) => historyState(flow, flow.steps.find((s) => s.id === id)!)

  it('holds the version, the flow and the step, and nothing else', () => {
    expect(state(FLOWS['sign-in'], 'sign-in/password')).toEqual({ v: 1, flow: 'sign-in', step: 'sign-in/password' })
  })

  it('restores identify and a waiting step after a refresh', () => {
    const r = restoreFrom(state(FLOWS.identify, 'identify/identifier'), FLOWS)
    expect(r.kind === 'show' && r.at.step.id).toBe('identify/identifier')
    const waiting = restoreFrom(state(FLOWS['sign-in'], 'sign-in/magic-link-sent'), FLOWS)
    expect(waiting.kind === 'show' && waiting.at.step.id).toBe('sign-in/magic-link-sent')
  })

  it('sends any other step to identify with the notice', () => {
    for (const { flow, step } of allSteps) {
      if (step.resumable || step.lostState.goTo !== 'identify/identifier') continue
      const r = restoreFrom(state(flow, step.id), FLOWS)
      expect(r.kind, step.id).toBe('lost')
      if (r.kind === 'lost') {
        expect(r.to.step.id).toBe('identify/identifier')
        expect(r.notice).toBe('ul.too_long_sign_in_again')
      }
    }
  })

  it('restarts the flow on an unknown version, flow or step', () => {
    for (const bad of [null, undefined, 'x', {}, { v: 2, flow: 'identify', step: 'identify/identifier' },
      { v: 1, flow: 'nope', step: 'identify/identifier' }, { v: 1, flow: 'identify', step: 'identify/nope' }]) {
      expect(readHistoryState(bad, FLOWS), JSON.stringify(bad)).toBeNull()
      expect(restoreFrom(bad, FLOWS).kind).toBe('start')
    }
  })
})

describe('where /identify leads', () => {
  const base: IdentifyResponse = { status: 'existing_user', methods: [], otp_channels: [], default_channel: 'email' }
  const route = (res: Partial<IdentifyResponse>, id = 'a@b.co', showRegister = true) =>
    routeIdentify({ ...base, ...res }, id, { showRegister })

  it('prefers a passkey, then a password for an email, then a code, then a password for a phone', () => {
    expect(route({ passkey_available: true, methods: ['passkey', 'password', 'email_otp'], is_email: true })).toBe('method:passkey')
    expect(route({ password_set: true, methods: ['password', 'email_otp'], is_email: true })).toBe('method:password')
    expect(route({ methods: ['email_otp'], is_email: true })).toBe('method:email-code')
    expect(route({ methods: ['otp'], is_email: false }, '+14155550123')).toBe('method:sms-code')
    expect(route({ password_set: true, methods: ['password'], is_email: false }, '+14155550123')).toBe('method:phone-password')
  })

  it('says so when an account has no way in', () => {
    expect(route({ methods: [] })).toEqual({ error: expect.any(String) })
  })

  it('routes an SSO domain to the choice, or straight out when SSO is the only method', () => {
    const sso = { org_slug: 'acme', org_name: 'Acme', required: true }
    expect(route({ status: 'sso', sso, methods: ['sso'] })).toBe('method:sso-redirect')
    expect(route({ status: 'sso', sso, methods: ['sso', 'password'] })).toBe('method:sso-choice')
  })

  it('sends an unknown address to sign-up by what the app allows, or refuses', () => {
    expect(route({ status: 'new_user', is_email: true, passwordless_sign_up: true })).toBe('method:sign-up-code')
    expect(route({ status: 'new_user', is_email: true })).toBe('method:sign-up-password')
    expect(route({ status: 'new_user', is_email: true }, 'a@b.co', false)).toEqual({ error: expect.any(String) })
    expect(route({ status: 'new_user', is_email: false }, '+14155550123')).toBe('method:sms-code')
  })
})

describe('the second factor and the first factor\'s endings', () => {
  it('a requires_mfa or enrollment_required answer continues into mfa from every flow that signs in', () => {
    for (const id of ['identify', 'sign-in', 'sign-up', 'mfa', 'magic-link', 'sso-return']) {
      expect(FLOWS[id].defaults.requires_mfa, id).toEqual({ end: 'continue', flow: 'mfa', step: 'mfa/challenge' })
      expect(FLOWS[id].defaults.enrollment_required, id).toEqual({ end: 'continue', flow: 'mfa', step: 'mfa/enroll' })
      expect(FLOWS[id].defaults.ok, id).toEqual({ end: 'signed_in' })
    }
  })

  it('the mfa challenge goes to the lost-state target when the challenge is gone', () => {
    const step = FLOWS.mfa.steps.find((s) => s.id === 'mfa/challenge')!
    expect(step.on.mfa_expired).toEqual({ step: 'identify/identifier' })
    expect(step.on.mfa_attempts_exceeded).toEqual({ step: 'identify/identifier' })
  })
})

