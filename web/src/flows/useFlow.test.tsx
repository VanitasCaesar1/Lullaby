// @vitest-environment jsdom
import { StrictMode, useState } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { BrowserRouter, Router, type Navigator, type To } from 'react-router'
import { ApiError } from '@/lib/api'
import { CATALOGUES } from '@/lib/i18n'
import { getOAuthParams } from '@/lib/oauth'
import { LOST_STATE_NOTICE } from './engine'
import { useFlow, type FlowHandle } from './useFlow'
import type { CallResult, FlowDefinition, FlowRegistry, StepCall, StepProps } from './types'

const captcha = vi.hoisted(() => ({ config: null as { siteKey: string } | null }))
vi.mock('@/lib/api-helpers', async (original) => ({
  ...(await original<typeof import('@/lib/api-helpers')>()),
  fetchCaptchaConfig: () => Promise.resolve(captcha.config),
}))

/** A step that draws its id as a heading and reports what a button says. */
function Screen({ id }: { id: string }) {
  return function Step({ report, status }: StepProps) {
    return (
      <div>
        <h1 data-lx-part="title">{id}</h1>
        <p data-testid="error">{status.error}</p>
        <p data-testid="notice">{status.notice}</p>
        <p data-testid="lockout">{status.lockout?.seconds ?? 0}</p>
        <p data-testid="network">{String(status.network)}</p>
        <p data-testid="resend">{status.resend}</p>
        <button onClick={() => report({ type: 'submit', value: { go: 'on' } })}>submit</button>
        <button onClick={() => report({ type: 'back' })}>back</button>
        <button onClick={() => report({ type: 'resend' })}>resend</button>
      </div>
    )
  }
}

const lost = { goTo: 'a/one', notice: LOST_STATE_NOTICE }
const ok: StepCall = async () => ({ outcome: 'ok' })

function flows(call: StepCall = ok, extra: Partial<FlowDefinition['steps'][number]> = {}): { registry: FlowRegistry; a: FlowDefinition } {
  const a: FlowDefinition = {
    id: 'a',
    page: 'sign-in',
    start: 'a/one',
    defaults: { requires_mfa: { end: 'continue', flow: 'b' } },
    steps: [
      { id: 'a/one', component: Screen({ id: 'one' }), call: ok, routes: [], on: { ok: { step: 'a/two' }, 'method:wait': { step: 'a/wait' } }, resumable: true, lostState: { goTo: 'a/one' } },
      { id: 'a/wait', component: Screen({ id: 'wait' }), call: ok, routes: [], on: { ok: { step: 'a/three' } }, resumable: true, lostState: { goTo: 'a/one' } },
      { id: 'a/two', component: Screen({ id: 'two' }), call, routes: [], on: { ok: { step: 'a/three' }, 'method:other': { end: 'redirected' } }, resumable: false, lostState: lost, captcha: true, timers: { lockout: true, resend: 5 }, ...extra },
      { id: 'a/three', component: Screen({ id: 'three' }), routes: [], on: {}, resumable: false, lostState: lost },
    ],
  }
  const b: FlowDefinition = {
    id: 'b',
    page: 'mfa',
    start: 'b/one',
    defaults: { ok: { end: 'signed_in' } },
    steps: [{ id: 'b/one', component: Screen({ id: 'b-one' }), call: ok, routes: [], on: {}, resumable: false, lostState: lost }],
  }
  const finish: FlowDefinition = { id: 'finish', start: 'f/one', needsToken: true, defaults: {}, steps: [{ id: 'f/one', routes: [], on: {}, resumable: false, lostState: lost }] }
  return { registry: { a, b, finish }, a }
}

const stepOf = (flow: FlowDefinition, id: string) => flow.steps.find((x) => x.id === id)!

let handle: FlowHandle
function Host({ def, registry, ...options }: { def: FlowDefinition; registry: FlowRegistry } & Partial<Parameters<typeof useFlow>[1]>) {
  handle = useFlow(def, { oauth: getOAuthParams('?client_id=app&redirect_uri=https://app.example/cb'), registry, ...options })
  const Step = handle.step.component
  return <div data-lx-part="card">{Step ? <Step {...handle.props} /> : null}</div>
}

const mount = (def: FlowDefinition, registry: FlowRegistry, options: Partial<Parameters<typeof useFlow>[1]> = {}) =>
  render(<BrowserRouter><Host def={def} registry={registry} {...options} /></BrowserRouter>)
const heading = () => screen.getByRole('heading').textContent
const press = async (name: string) => { await act(async () => { screen.getByText(name).click() }) }
const tick = (ms = 30) => act(async () => { await new Promise((r) => setTimeout(r, ms)) })
const usr = () => window.history.state?.usr

beforeEach(() => {
  captcha.config = null
  window.history.replaceState(null, '', '/universal-login?client_id=app')
})
afterEach(() => { cleanup(); vi.useRealTimers() })

describe('useFlow: steps and history', () => {
  it('starts at the flow\'s first step and writes { v, flow, step } into the history entry, nothing else', async () => {
    const { a, registry } = flows()
    mount(a, registry, { identifier: 'ada@example.com' })
    expect(heading()).toBe('one')
    await waitFor(() => expect(usr()).toEqual({ v: 1, flow: 'a', step: 'a/one' }))
    // The identifier stays in memory: nowhere in what the browser keeps.
    expect(JSON.stringify(window.history.state)).not.toContain('ada@example.com')
    expect(handle.ctx.identifier).toBe('ada@example.com')
  })

  it('moves to the mapped step on submit; leaving the first step replaces its entry, the next change adds one', async () => {
    const { a, registry } = flows()
    mount(a, registry)
    const before = window.history.length
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    // Back from the first entry leaves the sign-in (CUJ 2), so the first step's entry becomes the second step's.
    expect(window.history.length).toBe(before)
    expect(usr()).toEqual({ v: 1, flow: 'a', step: 'a/two' })
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    expect(window.history.length).toBe(before + 1)
    expect(usr()).toEqual({ v: 1, flow: 'a', step: 'a/three' })
    expect(handle.page).toBe('sign-in')
    expect(window.location.search).toBe('?client_id=app')
  })

  it('sets the page id from the running flow', async () => {
    const { a, registry } = flows()
    mount(a, registry)
    expect(handle.page).toBe('sign-in')
  })

  it('does not put a login_hint back in the address when it changes step', async () => {
    const { a, registry } = flows()
    window.history.replaceState(null, '', '/universal-login?client_id=app&login_hint=ada%40example.com')
    mount(a, registry)
    window.history.replaceState(window.history.state, '', '/universal-login?client_id=app')
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    expect(window.location.search).toBe('?client_id=app')
  })

  it('a refresh in a step that cannot be restored goes to its lost-state target, with the notice, by replace', async () => {
    const { a, registry } = flows()
    window.history.replaceState({ usr: { v: 1, flow: 'a', step: 'a/two' }, key: 'x', idx: 0 }, '', '/universal-login?client_id=app')
    const before = window.history.length
    mount(a, registry)
    expect(heading()).toBe('one')
    expect(screen.getByTestId('notice').textContent).toBe('That took too long. Sign in again.')
    await waitFor(() => expect(usr()).toEqual({ v: 1, flow: 'a', step: 'a/one' }))
    expect(window.history.length).toBe(before)
  })

  it('a refresh in a resumable step shows it again, with no notice', () => {
    const { a, registry } = flows()
    window.history.replaceState({ usr: { v: 1, flow: 'a', step: 'a/one' }, key: 'x', idx: 0 }, '', '/universal-login?client_id=app')
    mount(a, registry)
    expect(heading()).toBe('one')
    expect(screen.getByTestId('notice').textContent).toBe('')
  })

  it('an unknown version or step restarts the flow', async () => {
    const { a, registry } = flows()
    window.history.replaceState({ usr: { v: 9, flow: 'a', step: 'a/two' }, key: 'x', idx: 0 }, '', '/universal-login?client_id=app')
    mount(a, registry)
    expect(heading()).toBe('one')
    await waitFor(() => expect(usr()).toEqual({ v: 1, flow: 'a', step: 'a/one' }))
  })

  it('Back to a resumable step shows it; Forward onto one that cannot be restored goes to the lost-state target', async () => {
    const { a, registry } = flows()
    a.steps[0].call = async () => ({ outcome: 'method:wait' })
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('wait'))
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    await act(async () => { window.history.back(); await new Promise((r) => setTimeout(r, 30)) })
    expect(heading()).toBe('wait')
    expect(screen.getByTestId('notice').textContent).toBe('')
    await act(async () => { window.history.forward(); await new Promise((r) => setTimeout(r, 30)) })
    expect(heading()).toBe('one')
    expect(screen.getByTestId('notice').textContent).toBe('That took too long. Sign in again.')
  })

  it('Back after the server accepted the step goes to the earlier step\'s lost-state target', async () => {
    const { a, registry } = flows()
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    // Back is the browser's Back: the entry before is step two, which cannot be restored.
    await act(async () => { window.history.back(); await new Promise((r) => setTimeout(r, 30)) })
    expect(heading()).toBe('one')
    expect(screen.getByTestId('notice').textContent).toBe('That took too long. Sign in again.')
  })

  it('a Back button on the first entry goes to the step\'s lost-state target by replace, with no notice', async () => {
    const { a, registry } = flows()
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    const length = window.history.length
    await press('back')
    await waitFor(() => expect(heading()).toBe('one'))
    expect(screen.getByTestId('notice').textContent).toBe('')
    expect(window.history.length).toBe(length)
    expect(usr()).toEqual({ v: 1, flow: 'a', step: 'a/one' })
  })

  it('a Back button after a step with an entry of its own goes back through the history', async () => {
    const { a, registry } = flows()
    a.steps[0].call = async () => ({ outcome: 'method:wait' })
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('wait'))
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    await press('back')
    await waitFor(() => expect(heading()).toBe('wait'))
    expect(screen.getByTestId('notice').textContent).toBe('')
  })

  it('a refresh in a step reached by Back-able entries goes to identify and Back from there leaves (CUJ 2)', async () => {
    const { a, registry } = flows()
    window.history.replaceState(null, '', '/before')
    window.history.pushState(null, '', '/universal-login?client_id=app')
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    // A refresh: a new page load at the entry the person was on, which holds only { v, flow, step }.
    cleanup()
    mount(a, registry)
    expect(heading()).toBe('one')
    expect(screen.getByTestId('notice').textContent).toBe('That took too long. Sign in again.')
    await act(async () => { window.history.back(); await new Promise((r) => setTimeout(r, 30)) })
    expect(window.location.pathname).toBe('/before')
  })
})

describe('useFlow: endings', () => {
  it('continues into another flow, and `signed_in` into finish only with an access token', async () => {
    const withToken: StepCall = async () => ({ outcome: 'ok', tokens: { access: 'token' } })
    const { a, registry } = flows()
    const b = registry.b
    b.steps[0].call = withToken
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    // requires_mfa continues into b
    stepOf(a, 'a/two').call = async () => ({ outcome: 'requires_mfa' })
    await press('submit')
    await waitFor(() => expect(heading()).toBe('b-one'))
    expect(handle.page).toBe('mfa')
    expect(usr()).toEqual({ v: 1, flow: 'b', step: 'b/one' })
    await press('submit')
    await waitFor(() => expect(handle.step.id).toBe('f/one'))
  })

  it('refuses to start finish without an access token', async () => {
    const onEnd = vi.fn()
    const { a, registry } = flows()
    registry.b.steps[0].call = ok
    stepOf(a, 'a/two').call = async () => ({ outcome: 'requires_mfa' })
    mount(a, registry, { onEnd })
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    await press('submit')
    await waitFor(() => expect(heading()).toBe('b-one'))
    await press('submit')
    await waitFor(() => expect(onEnd).toHaveBeenCalledWith({ end: 'failed', code: 'no_token' }, expect.anything()))
    expect(handle.ended).toEqual({ end: 'failed', code: 'no_token' })
  })

  it('ends redirected through the leave hook (location.replace by default)', async () => {
    const leave = vi.fn()
    const { a, registry } = flows(async (_ctx, _in, env) => { env.leave('https://idp.example/'); return { outcome: 'method:other' } })
    mount(a, registry, { leave })
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    await press('submit')
    await waitFor(() => expect(leave).toHaveBeenCalledWith('https://idp.example/'))
    expect(handle.ended).toEqual({ end: 'redirected' })
  })
})

describe('useFlow: a step\'s call', () => {
  async function toStepTwo(call: StepCall, extra = {}) {
    const { a, registry } = flows(call, extra)
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    return { a, registry }
  }

  it('shows a refusal\'s words and stays', async () => {
    await toStepTwo(async () => { throw new ApiError(401, 'x', { error: 'invalid_code', message: 'Wrong code' }) })
    await press('submit')
    await waitFor(() => expect(screen.getByTestId('error').textContent).toBe(CATALOGUES.en['error.invalid_code']))
    expect(heading()).toBe('two')
    expect(screen.getByTestId('network').textContent).toBe('false')
  })

  it('a network failure says so and keeps the step\'s input (status.network)', async () => {
    await toStepTwo(async () => { throw new TypeError('Failed to fetch') })
    await press('submit')
    await waitFor(() => expect(screen.getByTestId('network').textContent).toBe('true'))
    expect(screen.getByTestId('error').textContent).toBe(CATALOGUES.en['error.network'])
  })

  it('retries once when the server asks for the security check, now with a token', async () => {
    captcha.config = { siteKey: 'k' }
    const seen: { retry: boolean; token: string | undefined }[] = []
    const call: StepCall = async (_c, _i, env) => {
      seen.push({ retry: env.retry, token: env.retry ? await env.captchaToken() : undefined })
      if (!env.retry) throw new ApiError(403, 'x', { error: 'captcha_required', message: 'x' })
      return { outcome: 'ok' }
    }
    await toStepTwo(call)
    // The widget's token, as the Turnstile callback writes it.
    handle.props.captcha.tokenRef.current = 'turnstile-token'
    await waitFor(() => expect(handle.props.captcha.config).not.toBeNull())
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    expect(seen).toEqual([{ retry: false, token: undefined }, { retry: true, token: 'turnstile-token' }])
    expect(handle.props.captcha.tokenRef.current).toBe('')
  })

  it('does not retry a step that has no captcha, or a second captcha_required', async () => {
    const call = vi.fn(async () => { throw new ApiError(403, 'x', { error: 'captcha_required', message: 'x' }) })
    await toStepTwo(call, { captcha: false })
    await press('submit')
    await waitFor(() => expect(screen.getByTestId('error').textContent).not.toBe(''))
    expect(call).toHaveBeenCalledTimes(1)
  })

  it('starts a countdown from retry_after, holds the submit until it ends, and announces it by seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    let calls = 0
    await toStepTwo(async () => {
      calls += 1
      throw new ApiError(429, 'x', { error: 'rate_limited', message: 'x', retry_after: 3 })
    })
    await press('submit')
    await waitFor(() => expect(screen.getByTestId('lockout').textContent).toBe('3'))
    // The submit does nothing while it counts.
    await press('submit')
    expect(calls).toBe(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
    expect(screen.getByTestId('lockout').textContent).toBe('2')
    await act(async () => { await vi.advanceTimersByTimeAsync(2100) })
    expect(screen.getByTestId('lockout').textContent).toBe('0')
    await press('submit')
    expect(calls).toBe(2)
  })

  it('runs the step\'s enter on arrival and counts down before another code can be asked for', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const enter = vi.fn<StepCall>(async () => ({ outcome: 'view:sent' }))
    await toStepTwo(ok, { enter })
    await waitFor(() => expect(enter).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.getByTestId('resend').textContent).toBe('5'))
    // Not before the countdown ends.
    await press('resend')
    expect(enter).toHaveBeenCalledTimes(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(5200) })
    expect(screen.getByTestId('resend').textContent).toBe('0')
    await press('resend')
    await waitFor(() => expect(enter).toHaveBeenCalledTimes(2))
    expect(enter.mock.calls[1][1]).toEqual({ resend: true })
  })

  it('does not run enter again on a refresh or Back onto the step', async () => {
    const enter = vi.fn<StepCall>(async () => ({ outcome: 'view:sent' }))
    const { a, registry } = flows(ok, { enter, resumable: true })
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(enter).toHaveBeenCalledTimes(1))
    await act(async () => { window.history.back(); await new Promise((r) => setTimeout(r, 30)) })
    await act(async () => { window.history.forward(); await new Promise((r) => setTimeout(r, 30)) })
    expect(heading()).toBe('two')
    expect(enter).toHaveBeenCalledTimes(1)
  })

  it('merges what a call hands over into the context and carries a notice to the next step', async () => {
    const result: CallResult = { outcome: 'ok', identifier: 'x@y.co', tokens: { mfa: 'm' }, data: { isEmail: true }, notice: 'Because.' }
    await toStepTwo(async () => result)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    expect(handle.ctx.identifier).toBe('x@y.co')
    expect(handle.ctx.tokens.mfa).toBe('m')
    expect(handle.ctx.data.isEmail).toBe(true)
    expect(screen.getByTestId('error').textContent).toBe('Because.')
  })

  it('a mapped error code that leaves for the lost-state target says so with that notice, any other with its own words', async () => {
    const { a, registry } = flows(async () => { throw new ApiError(401, 'x', { error: 'mfa_expired', message: 'x' }) })
    stepOf(a, 'a/two').on.mfa_expired = { step: 'a/one' }
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('two'))
    await press('submit')
    await waitFor(() => expect(heading()).toBe('one'))
    expect(screen.getByTestId('notice').textContent).toBe('That took too long. Sign in again.')
    expect(screen.getByTestId('error').textContent).toBe('')
  })
})

describe('useFlow: a flow that starts with a call', () => {
  it('starts that step again on a refresh onto it, where it is its own lost-state target', async () => {
    const enter = vi.fn<StepCall>(async () => ({ outcome: 'view:waiting' }))
    const { a, registry } = flows()
    a.steps[0] = { ...a.steps[0], enter, resumable: false }
    window.history.replaceState({ usr: { v: 1, flow: 'a', step: 'a/one' }, key: 'x', idx: 0 }, '', '/universal-login?client_id=app')
    mount(a, registry)
    await waitFor(() => expect(enter).toHaveBeenCalledTimes(1))
  })

  it('runs the first step\'s enter once, even where effects run twice (a link\'s token is single use)', async () => {
    const enter = vi.fn<StepCall>(async () => ({ outcome: 'ok' }))
    const { a, registry } = flows()
    a.steps[0].enter = enter
    render(<StrictMode><BrowserRouter><Host def={a} registry={registry} /></BrowserRouter></StrictMode>)
    await waitFor(() => expect(heading()).toBe('two'))
    expect(enter).toHaveBeenCalledTimes(1)
  })
})

describe('useFlow: focus', () => {
  it('moves focus to the new step\'s heading on every step change, Back included', async () => {
    const { a, registry } = flows()
    mount(a, registry)
    await press('submit')
    await waitFor(() => expect(screen.getByRole('heading', { name: 'two' })).toBe(document.activeElement))
    await press('submit')
    await waitFor(() => expect(screen.getByRole('heading', { name: 'three' })).toBe(document.activeElement))
    // Back lands on step two, which cannot be restored: identify, and focus follows.
    await act(async () => { window.history.back(); await new Promise((r) => setTimeout(r, 30)) })
    await waitFor(() => expect(screen.getByRole('heading', { name: 'one' })).toBe(document.activeElement))
  })
})

describe('useFlow: a router that renders a location late', () => {
  // React Router applies a navigation as a transition, so its render can land after the hook has moved on: steps with
  // no screen replace the entry one after another (the sign-in's ending: return, then consent). A location the hook
  // has already navigated past is not Back onto a dead step, and must not send the person to sign in again.
  it('ignores a rendered location that history has already moved past', async () => {
    const { a, registry } = flows()
    a.steps[1] = { id: 'a/two', enter: ok, routes: [], on: { ok: { step: 'a/three' } }, resumable: false, lostState: lost }
    type Entry = { pathname: string; search: string; hash: string; state: unknown; key: string }
    const navigations: Entry[] = []
    let setRendered: (e: Entry) => void = () => {}
    const write = (replace: boolean) => (to: To, state?: unknown) => {
      const path = typeof to === 'string' ? { pathname: to, search: '', hash: '' } : { pathname: to.pathname ?? '/', search: to.search ?? '', hash: to.hash ?? '' }
      const entry = { ...path, state: state ?? null, key: `k${navigations.length + 1}` }
      navigations.push(entry)
      const record = { usr: entry.state, key: entry.key, idx: 0 }
      if (replace) window.history.replaceState(record, '', `${path.pathname}${path.search}${path.hash}`)
      else window.history.pushState(record, '', `${path.pathname}${path.search}${path.hash}`)
    }
    const navigator: Navigator = { createHref: (to) => (typeof to === 'string' ? to : `${to.pathname ?? ''}${to.search ?? ''}`), go: () => {}, push: write(false), replace: write(true) }
    const start: Entry = { pathname: '/universal-login', search: '?client_id=app', hash: '', state: null, key: 'k0' }
    window.history.replaceState({ usr: null, key: 'k0', idx: 0 }, '', '/universal-login?client_id=app')
    function Late() {
      const [rendered, set] = useState(start)
      setRendered = set
      return <Router location={rendered} navigator={navigator}><Host def={a} registry={registry} /></Router>
    }
    render(<Late />)
    await press('submit')
    await waitFor(() => expect(heading()).toBe('three'))
    const toTwo = navigations.find((n) => (n.state as { step?: string } | null)?.step === 'a/two')!
    const toThree = navigations.find((n) => (n.state as { step?: string } | null)?.step === 'a/three')!
    // The router renders the entry for a/two only now, after the hook has gone on to a/three.
    await act(async () => { setRendered(toTwo) })
    await tick()
    expect(heading()).toBe('three')
    expect(screen.getByTestId('notice').textContent).toBe('')
    await act(async () => { setRendered(toThree) })
    await tick()
    expect(heading()).toBe('three')
  })
})
