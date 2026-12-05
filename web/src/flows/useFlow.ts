/**
 * `useFlow(definition)`: runs any flow definition (docs/designs/flows-and-contracts.md §1, item 34).
 *
 * The page draws the current step (`handle.step.component` with `handle.props`) and the step reports what the person
 * did (`report`). The hook, never the page, chooses the next step:
 * - Each step change is react-router's `navigate(url, { state: { v: 1, flow, step } })`. The URL is the one the page is
 *   on (read from `window.location`, so a `login_hint` the page already removed does not come back); the state holds
 *   no identifier and no token.
 * - A refresh, Back or Forward lands on a state the hook did not set: a resumable step is shown, any other goes to its
 *   lost-state target with `replace` and the notice `ul.too_long_sign_in_again`, so Back never returns to the dead
 *   step. An unknown `v`, flow or step restarts the flow.
 * - The step's call runs once more on `captcha_required` when the step has `captcha`, as `withCaptcha` did.
 * - A `retry_after` answer starts a countdown (`timers.lockout`) and a sent code starts the resend countdown
 *   (`timers.resend`); both are announced at their start and at 10 seconds, not every second.
 * - Errors go through `describeError`; a network failure keeps the person's input (`status.network`).
 * - Focus moves to the new step's heading on every step change, Back and Forward included.
 * - An ending that leaves does so with `location.replace`.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { fetchCaptchaConfig, isCaptchaRequired, redirectIfSsoRequired, type CaptchaConfig } from '@/lib/api-helpers'
import { captchaPending } from '@/lib/captcha-gate'
import { codeText, describeError, errorCode, retryAfterSeconds } from '@/lib/errors'
import { tr } from '@/lib/i18n'
import type { OAuthParams } from '@/lib/oauth'
import type { PageId } from '@/lib/pages'
import { readReturnTo } from '@/lib/returnTo'
import { DEFAULT_SIGN_IN_OPTIONS, type SignInOptions } from '@/lib/sign-in-options'
import {
  applyResult, continueTarget, findStep, historyState, newContext, nextFor, readHistoryState, restoreFrom, signedInTarget,
  LOST_STATE_NOTICE, RECOVERY_LOST_NOTICE, type Located,
} from './engine'
import { FLOWS } from './index'
import type {
  CallResult, Ending, FlowContext, FlowDefinition, FlowEnv, FlowEvent, FlowRegistry, Next, StepDefinition, StepProps,
  StepStatus,
} from './types'

export interface UseFlowOptions {
  oauth: OAuthParams
  /** The step to start at when `history.state` names none (default: the flow's `start`). */
  start?: string
  registry?: FlowRegistry
  /** Pre-fills `ctx.identifier` (the `login_hint`). It stays in memory. */
  identifier?: string
  /** What the first step already has (the token in a link's address). Held in memory only. */
  data?: Partial<FlowContext['data']>
  /** An error shown on the first step (a session that ended). */
  initialError?: string
  /** What the page offers; read from the public sign-in experience by the page. */
  config?: SignInOptions
  /** Called when the flow ends `cancelled`, `failed` or `redirected`. */
  onEnd?: (ending: Ending, ctx: FlowContext) => void
  /** How an ending leaves (default: `location.replace`). */
  leave?: (url: string) => void
  /** The page id for flows that have none of their own (`finish`). */
  page?: PageId
}

export interface FlowHandle {
  flow: FlowDefinition
  step: StepDefinition
  ctx: FlowContext
  props: StepProps
  /** The public page id (`data-lx-page`): the running flow's, else the page's. */
  page: PageId | undefined
  ended: Ending | null
}

const IDLE: StepStatus = { pending: false, error: '', network: false, failures: 0, notice: '', lockout: null, resend: 0 }
const CAPTCHA_WAIT_STEPS = 40
const CAPTCHA_WAIT_MS = 250

interface View { flowId: string; stepId: string; direction: 'forward' | 'backward' }

/** The words of a lost-state notice key: the sign-in's, and the recovery's. The literals keep them in the catalogue check. */
const noticeText = (key: string | null | undefined): string =>
  key === LOST_STATE_NOTICE ? tr('ul.too_long_sign_in_again', "That took too long. Sign in again.")
    : key === RECOVERY_LOST_NOTICE ? tr('recover.too_long_start_again', "That took too long. Start again.") : ''

const currentUrl = () => `${window.location.pathname}${window.location.search}${window.location.hash}`
const routerIdx = () => (typeof window.history.state?.idx === 'number' ? (window.history.state.idx as number) : 0)

export function useFlow(definition: FlowDefinition, options: UseFlowOptions): FlowHandle {
  const registry = options.registry ?? FLOWS
  const navigate = useNavigate()
  const location = useLocation()
  const config = options.config ?? DEFAULT_SIGN_IN_OPTIONS

  const boot = useMemo(() => {
    const r = restoreFrom(location.state, registry)
    if (r.kind === 'show') return { at: r.at, notice: '' }
    if (r.kind === 'lost') return { at: r.to, notice: noticeText(r.notice) }
    const first = definition.steps.find((s) => s.id === (options.start ?? definition.start)) ?? definition.steps[0]
    return { at: { flow: definition, step: first }, notice: '' }
    // The first render only: later changes come through `show`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const [view, setViewState] = useState<View>({ flowId: boot.at.flow.id, stepId: boot.at.step.id, direction: 'forward' })
  const viewRef = useRef(view)
  const [ctx, setCtxState] = useState(() => ({ ...newContext(options.oauth, options.identifier), data: { ...options.data } }))
  const ctxRef = useRef(ctx)
  const [status, setStatus] = useState<StepStatus>({ ...IDLE, notice: boot.notice, error: options.initialError ?? '' })
  const statusRef = useRef(status)
  const [ended, setEnded] = useState<Ending | null>(null)
  const [captchaConfig, setCaptchaConfig] = useState<CaptchaConfig | null>(null)

  const optionsRef = useRef(options)
  optionsRef.current = options
  const configRef = useRef(config)
  configRef.current = config
  const navigateRef = useRef(navigate)
  navigateRef.current = navigate
  const captchaConfigRef = useRef(captchaConfig)
  captchaConfigRef.current = captchaConfig
  const shownAt = useRef(Date.now())
  const runId = useRef(0)
  const lockoutTimer = useRef<ReturnType<typeof setInterval> | undefined>(undefined)
  const resendTimer = useRef<ReturnType<typeof setInterval> | undefined>(undefined)
  const captchaToken = useRef('')
  const captchaWidget = useRef<string | undefined>(undefined)
  const captchaUsedAt = useRef(0)
  const captchaSpent = useRef(false)
  const idxRef = useRef(routerIdx())
  const entryIdx = useRef(routerIdx())
  const lastKey = useRef<string | null>(null)
  const mounted = useRef(true)
  /** The step's `enter` while it runs: a code typed meanwhile waits for it instead of being dropped. */
  const enterRun = useRef<Promise<void> | null>(null)

  const commitCtx = (next: FlowContext) => { ctxRef.current = next; setCtxState(next) }
  const patchStatus = (patch: Partial<StepStatus>) => {
    statusRef.current = { ...statusRef.current, ...patch }
    setStatus(statusRef.current)
  }
  const located = (): Located => findStep(registry, viewRef.current.stepId) ?? boot.at

  useEffect(() => { void fetchCaptchaConfig().then((c) => { if (mounted.current) setCaptchaConfig(c) }) }, [])
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      clearInterval(lockoutTimer.current)
      clearInterval(resendTimer.current)
    }
  }, [])

  // ── Countdowns ──
  function countdown(timer: { current: ReturnType<typeof setInterval> | undefined }, seconds: number, set: (n: number) => void) {
    clearInterval(timer.current)
    set(seconds)
    let left = seconds
    timer.current = setInterval(() => {
      left -= 1
      set(Math.max(left, 0))
      if (left <= 0) clearInterval(timer.current)
    }, 1000)
  }
  const startLockout = (seconds: number, rateLimit: boolean) =>
    countdown(lockoutTimer, seconds, (n) => patchStatus({ lockout: n > 0 ? { seconds: n, rateLimit } : null }))
  const startResend = (seconds: number) => countdown(resendTimer, seconds, (n) => patchStatus({ resend: n }))

  // ── Showing a step ──
  /** Make `to` the current step. `push` and `replace` also write the history entry; `none` follows one already there. */
  function show(
    to: Located,
    how: { history: 'push' | 'replace' | 'none'; direction: 'forward' | 'backward'; notice?: string; error?: string },
  ) {
    runId.current += 1
    shownAt.current = Date.now()
    clearInterval(lockoutTimer.current)
    clearInterval(resendTimer.current)
    const next: View = { flowId: to.flow.id, stepId: to.step.id, direction: how.direction }
    viewRef.current = next
    setViewState(next)
    patchStatus({ ...IDLE, failures: statusRef.current.failures, notice: how.notice ?? '', error: how.error ?? '' })
    if (how.history !== 'none') {
      navigateRef.current(currentUrl(), { replace: how.history === 'replace', state: historyState(to.flow, to.step) })
    }
    idxRef.current = how.history === 'push' ? idxRef.current + 1 : how.history === 'none' ? routerIdx() : idxRef.current
    // Arriving by a step change runs the step's `enter` (send the code; a step with no screen does only that). A
    // refresh or Back onto a waiting step restores it and sends nothing.
    if (how.history !== 'none' && to.step.enter) enterRun.current = run('enter', undefined)
  }

  function finishWith(ending: Ending, forCtx: FlowContext) {
    setEnded(ending)
    if (ending.end === 'failed') {
      patchStatus({ pending: false, error: errorText(ending.code) })
    } else patchStatus({ pending: false })
    optionsRef.current.onEnd?.(ending, forCtx)
  }

  /**
   * Follow `next` from step `from`. A step with a screen gets a history entry of its own (Back and Forward move between
   * steps); a step with none, and the step after a root, replace the current one. A root is a step that is its own
   * lost-state target (identify, the emailed link's page, the SSO return): leaving it replaces its entry, so Back from
   * the sign-in's first entry leaves the sign-in, as it did before there was history (CUJ 2).
   */
  function go(next: Next, forCtx: FlowContext, from: Located, error?: string, notice?: string) {
    const root = from.step.lostState.goTo === from.step.id
    const entry = (to: Located): 'push' | 'replace' => (root || !to.step.component ? 'replace' : 'push')
    if (!('end' in next)) {
      const to = findStep(registry, next.step)
      if (!to) return finishWith({ end: 'failed', code: 'unknown_step' }, forCtx)
      return show(to, { history: entry(to), direction: 'forward', error, notice })
    }
    if (next.end === 'signed_in') {
      const to = signedInTarget(registry, forCtx)
      if (!to) return finishWith({ end: 'failed', code: 'no_token' }, forCtx)
      return show(to, { history: 'replace', direction: 'forward' })
    }
    if (next.end === 'continue') {
      const to = continueTarget(registry, next)
      if (!to) return finishWith({ end: 'failed', code: 'unknown_step' }, forCtx)
      return show(to, { history: entry(to), direction: 'forward', error, notice })
    }
    return finishWith(next, forCtx)
  }

  const errorText = (code: string) => codeText(code) ?? tr('err.unknown', 'Something went wrong. Try again.')

  // ── Running a step's call ──
  async function run(which: 'call' | 'enter', input: unknown) {
    const at = located()
    const fn = at.step[which]
    if (!fn) return
    const id = ++runId.current
    captchaSpent.current = false
    patchStatus({ pending: true, error: '', notice: '', network: false })

    const env = (retry: boolean): FlowEnv => ({
      navigate: (path, o) => navigateRef.current(path, o),
      leave: (url) => (optionsRef.current.leave ?? ((u) => window.location.replace(u)))(url),
      config: configRef.current,
      retry,
      captchaToken: () => takeCaptchaToken(at),
    })

    let result: CallResult
    try {
      try {
        result = await fn(ctxRef.current, input, env(false))
      } catch (err) {
        if (!(at.step.captcha && captchaConfigRef.current && isCaptchaRequired(err))) throw err
        result = await fn(ctxRef.current, input, env(true))
      }
    } catch (err) {
      if (id === runId.current && mounted.current) refused(at, err)
      return
    } finally {
      if (captchaSpent.current && captchaWidget.current) window.turnstile?.reset(captchaWidget.current)
    }
    if (id !== runId.current || !mounted.current) return

    const nextCtx = applyResult(ctxRef.current, result)
    commitCtx(nextCtx)
    patchStatus({ pending: false })
    if (at.step.timers?.resend && (which === 'enter')) startResend(at.step.timers.resend)
    const next = nextFor(at.flow, at.step, result.outcome)
    if (next) go(next, nextCtx, at, result.notice)
    else if (result.notice) patchStatus({ error: result.notice })
  }

  /** The widget's token (waiting a moment for a new one after one was just spent), or undefined with captcha off. */
  async function takeCaptchaToken(at: Located): Promise<string | undefined> {
    if (!captchaConfigRef.current) return undefined
    let token = captchaToken.current
    // A widget that just mounted (the step was just entered) or just spent its token is making a new one.
    if (!token && (Date.now() - captchaUsedAt.current < 20_000 || Date.now() - shownAt.current < 20_000)) {
      for (let i = 0; i < CAPTCHA_WAIT_STEPS && !token; i++) {
        await new Promise((r) => setTimeout(r, CAPTCHA_WAIT_MS))
        token = captchaToken.current
      }
    }
    if (!token) {
      // The widget lives on the steps whose call the server gates; from any other the person starts again.
      if (!at.step.captcha) {
        const to = findStep(registry, at.step.lostState.goTo)
        if (to) show(to, { history: 'replace', direction: 'backward' })
      }
      throw new Error(captchaPending())
    }
    captchaToken.current = ''
    captchaUsedAt.current = Date.now()
    captchaSpent.current = true
    return token
  }

  /** A refusal: a mapped code leaves the step, a countdown starts, or the words show and the step stays. */
  function refused(at: Located, err: unknown) {
    // An organization that enforces SSO sends the browser there, as the sign-in page always did.
    redirectIfSsoRequired(err, optionsRef.current.oauth, readReturnTo())
    const code = errorCode(err)
    const mapped = code ? nextFor(at.flow, at.step, code) : null
    if (mapped) {
      patchStatus({ pending: false })
      // A refusal that sends the person to the step's lost-state target (an expired challenge) says so with that
      // target's notice (§1.3); any other mapped code gives its own words.
      const toLost = 'step' in mapped && mapped.step === at.step.lostState.goTo && at.step.lostState.notice
      if (toLost) return go(mapped, ctxRef.current, at, undefined, noticeText(at.step.lostState.notice))
      return go(mapped, ctxRef.current, at, describeError(err))
    }
    const wait = at.step.timers?.lockout ? retryAfterSeconds(err) : null
    if (wait !== null) {
      patchStatus({ pending: false, error: '', failures: statusRef.current.failures + 1 })
      return startLockout(wait, code !== 'account_locked')
    }
    patchStatus({
      pending: false,
      error: describeError(err),
      network: err instanceof TypeError,
      failures: statusRef.current.failures + 1,
    })
    // A step with no screen has nowhere to show it: the lost-state target does.
    if (!at.step.component) {
      const to = findStep(registry, at.step.lostState.goTo)
      if (to) show(to, { history: 'replace', direction: 'backward', error: describeError(err) })
    }
  }

  // ── Back, Forward, refresh ──
  useEffect(() => {
    if (lastKey.current === location.key) return
    const mounting = lastKey.current === null
    lastKey.current = location.key
    // The router renders a navigation as a transition, so it can arrive after the hook has navigated again (steps with
    // no screen replace the entry one after another). History has moved past such a location: it is not Back, and the
    // newer entry renders next. Back and Forward render the entry history is on, so they always pass.
    const latest = (window.history.state as { key?: unknown } | null)?.key
    if (!mounting && typeof latest === 'string' && latest !== location.key) return
    const cur = viewRef.current
    const at = readHistoryState(location.state, registry)
    // The hook's own navigation, or a refresh onto a step that can be shown. A refresh onto a step that cannot be
    // restored and is its own lost-state target (the emailed link's page, the SSO return) starts it again: its `enter`
    // runs, and finds the token or the fragment gone.
    if (at && at.flow.id === cur.flowId && at.step.id === cur.stepId && !(mounting && !at.step.resumable)) return
    const r = restoreFrom(location.state, registry)
    const direction = routerIdx() < idxRef.current ? 'backward' : 'forward'
    if (r.kind === 'show') show(r.at, { history: 'none', direction })
    else if (r.kind === 'lost') {
      // Back onto a dead step of an earlier load of the page (before a refresh): keep going back, out of the sign-in.
      if (direction === 'backward' && routerIdx() < entryIdx.current) {
        navigateRef.current(-1)
        return
      }
      show(r.to, {
        history: 'replace', direction: 'backward',
        notice: noticeText(r.notice),
      })
    } else {
      const first = definition.steps.find((s) => s.id === (optionsRef.current.start ?? definition.start)) ?? definition.steps[0]
      show({ flow: definition, step: first }, { history: 'replace', direction: 'backward' })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key])

  // ── Focus ──
  const firstView = useRef(true)
  useEffect(() => {
    if (firstView.current) { firstView.current = false; return }
    const heading = document.querySelector<HTMLElement>('[data-lx-part="card"] [data-lx-part="title"]')
    if (!heading) return
    if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1')
    heading.focus({ preventScroll: true })
  }, [view.stepId])

  // ── What a step reports ──
  const reportNow = (event: FlowEvent) => {
    const at = findStep(registry, viewRef.current.stepId)
    if (!at) return
    if (event.type === 'submit') {
      if (statusRef.current.lockout) return
      if (statusRef.current.pending) {
        const waiting = enterRun.current
        const stepId = viewRef.current.stepId
        if (waiting) void waiting.then(() => { if (viewRef.current.stepId === stepId && !statusRef.current.pending) void run('call', event.value) })
        return
      }
      void run('call', event.value)
    } else if (event.type === 'resend') {
      if (statusRef.current.pending || statusRef.current.resend > 0) return
      enterRun.current = run('enter', { resend: true })
    } else if (event.type === 'back') {
      if (routerIdx() > entryIdx.current) {
        navigateRef.current(-1)
        return
      }
      const to = findStep(registry, at.step.lostState.goTo)
      if (to) show(to, { history: 'replace', direction: 'backward' })
    } else {
      const own = nextFor(at.flow, at.step, 'cancelled')
      go(own ?? { end: 'cancelled' }, ctxRef.current, at)
    }
  }
  const reportRef = useRef(reportNow)
  reportRef.current = reportNow
  const report = useCallback((event: FlowEvent) => reportRef.current(event), [])

  const here = findStep(registry, view.stepId) ?? boot.at
  const props: StepProps = {
    ctx,
    report,
    status,
    captcha: { config: captchaConfig, tokenRef: captchaToken, widgetRef: captchaWidget },
    config,
    direction: view.direction,
  }
  return { flow: here.flow, step: here.step, ctx, props, page: here.flow.page ?? options.page, ended }
}

export { LOST_STATE_NOTICE }
