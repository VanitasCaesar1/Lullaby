/**
 * The rules `useFlow` follows, with no React and no browser: which step an outcome leads to, whether a state in
 * `history.state` can be restored, and where a lost state goes (docs/designs/flows-and-contracts.md §1.3 and §1.5).
 * They are plain functions so the definitions' rules are tested without a DOM.
 */
import type { FlowContext, FlowDefinition, FlowHistoryState, FlowRegistry, Next, Outcome, StepDefinition } from './types'

export const HISTORY_VERSION = 1

/** The notice every non-resumable step shows when its state is gone (an existing key; no new words). */
export const LOST_STATE_NOTICE = 'ul.too_long_sign_in_again'

/** The notice a recovery step shows when its state is gone (a recovery has no sign-in to go back to). */
export const RECOVERY_LOST_NOTICE = 'recover.too_long_start_again'

export interface Located {
  flow: FlowDefinition
  step: StepDefinition
}

/** The step with this id and the flow it is in. Step ids are unique across flows. */
export function findStep(registry: FlowRegistry, stepId: string): Located | null {
  for (const flow of Object.values(registry)) {
    const step = flow.steps.find((s) => s.id === stepId)
    if (step) return { flow, step }
  }
  return null
}

/** The next step or ending for an outcome: the step's own map, then the flow's default, else `null` (stay). */
export function nextFor(flow: FlowDefinition, step: StepDefinition, outcome: Outcome): Next | null {
  return step.on[outcome] ?? flow.defaults[outcome] ?? null
}

/** What `history.state` holds for a step: the version, the flow and the step, and nothing else. */
export function historyState(flow: FlowDefinition, step: StepDefinition): FlowHistoryState {
  return { v: HISTORY_VERSION, flow: flow.id, step: step.id }
}

/**
 * The flow and step a `history.state` names, or null when it names none this bundle knows: no state, a different `v`
 * (an upgrade), an unknown flow or step. The flow restarts then (§1.3).
 */
export function readHistoryState(state: unknown, registry: FlowRegistry): Located | null {
  if (!state || typeof state !== 'object') return null
  const s = state as Record<string, unknown>
  // The router wraps what `navigate(url, { state })` gets in `history.state.usr`; `location.state` is the inner object.
  if (s.v !== HISTORY_VERSION || typeof s.flow !== 'string' || typeof s.step !== 'string') return null
  const flow = registry[s.flow]
  const step = flow?.steps.find((x) => x.id === s.step)
  return flow && step ? { flow, step } : null
}

export type Restore =
  | { kind: 'show'; at: Located }
  | { kind: 'lost'; to: Located; notice: string | null }
  | { kind: 'start' }

/**
 * What to do when the browser lands on a state it did not get from a step change: a refresh, Back or Forward. A
 * resumable step is shown; any other goes to its lost-state target, with its notice (reached with `replace`, so Back
 * never returns to the dead step). An unknown state restarts the flow.
 */
export function restoreFrom(state: unknown, registry: FlowRegistry): Restore {
  const at = readHistoryState(state, registry)
  if (!at) return { kind: 'start' }
  if (at.step.resumable) return { kind: 'show', at }
  const to = findStep(registry, at.step.lostState.goTo)
  if (!to) return { kind: 'start' }
  return { kind: 'lost', to, notice: at.step.lostState.notice ?? null }
}

/** Every outcome a step can leave through, with its target: the step's own map, then the flow's defaults. */
export function edges(flow: FlowDefinition, step: StepDefinition): [Outcome, Next][] {
  const own = Object.entries(step.on) as [Outcome, Next][]
  const defaults = (Object.entries(flow.defaults) as [Outcome, Next][]).filter(([o]) => !(o in step.on))
  return [...own, ...defaults]
}

/** The step a `continue` ending enters: the named step, else the other flow's start. */
export function continueTarget(registry: FlowRegistry, next: Extract<Next, { end: 'continue' }>): Located | null {
  const flow = registry[next.flow]
  if (!flow) return null
  const stepId = next.step ?? flow.start
  const step = flow.steps.find((s) => s.id === stepId)
  return step ? { flow, step } : null
}

/** The step `signed_in` hands over to: the `finish` flow's first, only with an access token in the context. */
export function signedInTarget(registry: FlowRegistry, ctx: FlowContext): Located | null {
  const flow = registry.finish
  if (!flow) return null
  if (flow.needsToken && !ctx.tokens.access) return null
  const step = flow.steps.find((s) => s.id === flow.start)
  return step ? { flow, step } : null
}

/** A fresh context for a request. `data` and `tokens` start empty: a flow keeps secrets in memory only. */
export function newContext(oauth: FlowContext['oauth'], identifier?: string): FlowContext {
  return { oauth, identifier: identifier || undefined, tokens: {}, client: oauth.clientId, data: {} }
}

/** `ctx` after a call: the call's identifier, tokens and data merged in. */
export function applyResult(
  ctx: FlowContext,
  result: {
    identifier?: string
    oauth?: FlowContext['oauth']
    tokens?: Partial<FlowContext['tokens']>
    data?: Partial<FlowContext['data']>
  },
): FlowContext {
  return {
    ...ctx,
    oauth: result.oauth ?? ctx.oauth,
    identifier: result.identifier ?? ctx.identifier,
    tokens: result.tokens ? { ...ctx.tokens, ...result.tokens } : ctx.tokens,
    data: result.data ? { ...ctx.data, ...result.data } : ctx.data,
  }
}
