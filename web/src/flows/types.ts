/**
 * The types of the flow definitions (docs/designs/flows-and-contracts.md §1 and Phase 3, item 34).
 *
 * A flow is data: steps, the server call each makes, and a map from each outcome to the next step or an ending.
 * `useFlow` runs any definition; a step's component only draws it and reports what the person did.
 *
 * Where this goes beyond the design's listing (each one is needed to run today's pages from definitions):
 * - `StepDefinition.enter`: the call a step makes when it is entered (send the code), apart from `call`, which the
 *   person's submit makes. A step with no component runs `enter` at once.
 * - `StepDefinition.routes`: the server routes the step calls, as text, because a function cannot be read by the docs
 *   generator (item 41).
 * - `timers.lockout`: the step shows a countdown from `retry_after` and disables its submit until it ends.
 * - `FlowContext.data`, `tokens.refresh`: what one step hands the next, and the refresh token that goes with `access`.
 * - `FlowDefinition.defaults` and `start`: the flow's default for an outcome a step does not map, and its first step.
 * - `StepProps.status`, `captcha`, `config`: the step's pending state and error, the captcha widget's refs, and what
 *   the public sign-in experience offers.
 */
import type { ComponentType, MutableRefObject } from 'react'
import type { CaptchaConfig, IdentifyResponse, PendingTerms } from '@/lib/api-helpers'
import type { OAuthParams } from '@/lib/oauth'
import type { PageId } from '@/lib/pages'
import type { SignInOptions } from '@/lib/sign-in-options'
import type { SetupState } from '@/lib/api/setup'

/** A code from `contracts/errors.json`. The tests check that every error outcome a step maps is one of them. */
export type ErrorCodeString = string

/**
 * What a step's call answered. For a 2xx answer: `ok`, `requires_mfa`, `mfa_prompt` (the sign-in is complete and the
 * person is offered a second factor), `enrollment_required`, `password_change_required`. For a refusal: the error
 * code. `cancelled` is the person's own (the `cancel` event), not an answer. `method:<name>` and `view:<name>` are
 * routing outcomes a call returns for a decision the answer implies (the method `/identify` allows; a sub-view of a
 * step): they are not server words, and `view:*` stays on the step unless a step maps it.
 */
export type Outcome =
  | 'ok'
  | 'requires_mfa'
  | 'enrollment_required'
  | 'password_change_required'
  | 'mfa_prompt'
  | 'cancelled'
  | `method:${string}`
  | `view:${string}`
  | ErrorCodeString

/** The outcomes that are not error codes. */
export const STANDARD_OUTCOMES = ['ok', 'requires_mfa', 'enrollment_required', 'password_change_required', 'mfa_prompt', 'cancelled'] as const

/** Whether an outcome is a routing outcome (`method:*`, `view:*`) rather than a server word. */
export function isRoutingOutcome(outcome: string): boolean {
  return /^(method|view):[a-z0-9-]+$/.test(outcome)
}

export type Ending =
  /** Hand over to `finishSignIn` (an `ok` answer from the last step leads here). */
  | { end: 'signed_in' }
  /** Hand over to another flow (identify into sign-in or sign-up; any flow into `mfa`). */
  | { end: 'continue'; flow: string; step?: string }
  | { end: 'cancelled' }
  | { end: 'failed'; code: string }
  /** SSO or social sign-in leaves for another site. */
  | { end: 'redirected' }

export type Next = { step: string } | Ending

/** What a step's call returns: the outcome, and what the next step needs. */
export interface CallResult {
  outcome: Outcome
  /** Merged into `ctx.data`. */
  data?: Partial<FlowData>
  /** Merged into `ctx.tokens`; held in memory only. */
  tokens?: Partial<FlowContext['tokens']>
  /** The identifier as the call normalised it. */
  identifier?: string
  /** The request the sign-in finishes, when it is not the page's own (the one an SSO return or a magic link parked). */
  oauth?: OAuthParams
  /** Words the next step shows as its error (the reason the person was sent there). */
  notice?: string
}

/** What a call can use besides the context and the person's input. */
export interface FlowEnv {
  /** react-router's `navigate` (the consent page is opened in the app, with the token held in memory). */
  navigate: (path: string, options?: { replace?: boolean }) => void
  /** An ending that leaves: `location.replace`, so Back from the app does not re-enter a finished sign-in. */
  leave: (url: string) => void
  /**
   * The captcha token for a gated request, waiting for the widget when it has none yet. Undefined when captcha is
   * off. On a retry after `captcha_required` the call must send it; on the first attempt a call that the server
   * gates only on demand (identify) sends none.
   */
  captchaToken: () => Promise<string | undefined>
  /** True on the one retry after `captcha_required`. */
  retry: boolean
  /** What the page offers (identifiers, SSO, directory sign-in, sign-up). */
  config: SignInOptions
}

export type StepCall = (ctx: FlowContext, input: unknown, env: FlowEnv) => Promise<CallResult>

export interface StepDefinition {
  /** Internal, `<family>/<name>` (`sign-in/password`). It is `data-lx-step`, not public. */
  id: string
  /** The component that draws the step. None: the step has no screen and runs `enter` at once. */
  component?: ComponentType<StepProps>
  /** What the person's submit does on the server. */
  call?: StepCall
  /** What entering the step does on the server (send the code). `resend` runs it again. */
  enter?: StepCall
  /** The server routes `call` and `enter` use, `METHOD /path`, for the generated reference. */
  routes: string[]
  /** An outcome the step maps; any other follows the flow's `defaults`, else the step stays. */
  on: Partial<Record<Outcome, Next>>
  /** The call needs a captcha token (the steps `CAPTCHA_STEPS` covers today). */
  captcha?: boolean
  /** Survives a refresh. Only identify and the waiting steps that need no secret do. */
  resumable: boolean
  /** Where a refresh, Back or Forward onto a step that cannot be restored goes, with the notice key. */
  lostState: { goTo: string; notice?: string }
  timers?: { resend?: number; lockout?: boolean }
  /** The page's wide card (consent, the setup portal). */
  wide?: boolean
  /** Where this step differs from §1.5's defaults, in words, for the generated reference. */
  exceptions?: Record<string, string>
}

export interface FlowDefinition {
  /** `identify`, `sign-in`, `sign-up`, `mfa`, `magic-link`, `sso-return`, `invitation`, `finish`. */
  id: string
  /** The public page id its steps carry (`data-lx-page`); `finish` has none and takes the calling page's. */
  page?: PageId
  /** The step a flow starts at. */
  start: string
  /** The other steps pages start it at (`recovery` has five pages); they pass one as `useFlow`'s `start`. */
  entries?: string[]
  steps: StepDefinition[]
  /** The flow's answer for an outcome a step does not map. */
  defaults: Partial<Record<Outcome, Next>>
  /** The flow refuses to start without `ctx.tokens.access` (`finish`). */
  needsToken?: boolean
}

export type FlowRegistry = Record<string, FlowDefinition>

/** What one step hands the next. Everything here is held in memory and none of it is written to history or storage. */
export interface FlowData {
  /** The answer of `/identify`. */
  identify: IdentifyResponse
  /** `ctx.identifier` is an email address (else a phone number). */
  isEmail: boolean
  /** How the person signed in, for the passkey nudge: a password or passkey, or a code. */
  loginMethod: 'password' | 'otp'
  /** The code step: where it was sent, and what finishes it. */
  code: { requestId: string; signupToken?: string; passwordless?: boolean }
  /** A sign-up in progress (the name and password the person chose, held until the code). */
  signup: { name?: string; password?: string }
  /** An account the passwordless sign-up just created: its tokens wait for the name. */
  newAccount: { accessToken: string; refreshToken: string }
  /** The second factors the account has, and where the challenge came from. */
  mfa: { methods: string[]; tried?: boolean }
  /** Forced enrolment: the factors on offer, the sub-view, and the values the views show. */
  enroll: {
    factors: string[]
    view: 'pick' | 'totp' | 'backup'
    qr?: string
    secret?: string
    passkeyEnrolled?: boolean
    backupCodes?: string[]
    /** Enrolment for an organization's SSO: it ends at the organization's sign-in, not at a token. */
    sso?: { slug: string }
  }
  /** A starting or breached password to replace, and whether the breach is why. */
  passwordChange: { afterBreach: boolean }
  /** The terms the app asks for, shown when `POST /authorize` refuses with `terms_required`. */
  terms: PendingTerms
  /** The consent URL `completeOAuthFlow` answered (the consent page takes it from there). */
  consentUrl: string
  /** Where the request was parked, so `finishSignIn` drops it when done. */
  parked: 'magic-link' | 'sso'
  /** A sign-in link was sent to this address (the waiting step). */
  linkSent: boolean
  /** The magic link or SSO return landed in a browser that did not start the sign-in. */
  otherDevice: boolean
  /** The token in the emailed link's address. */
  linkToken: string
  /** The page the sign-in was for (`return_to`), for a sign-in to the account pages. */
  returnTo: string
  /** An SSO sign-in that the organization's portal started, waiting for the person to confirm it. */
  portal: { email: string; org: string; replacesOther: boolean; access: string; refresh: string }
  /** Recovery in progress: what one step hands the next (the attempt, the way chosen, the code, the reset token). */
  recovery: {
    attemptId?: string
    rung?: 'phone_code' | 'email_code' | 'backup_code'
    proven?: string[]
    requestId?: string
    code?: string
    resetToken?: string
    cancelToken?: string
    removal?: { authenticator: boolean; passkeys: boolean; at: string }
  }
  /** The consent page: the token the app's sign-in holds, and the app and scopes it asks about (or why it can't). */
  consentApp: { bearer?: string; name?: string; scopes?: string[]; error?: string }
  /** The device page: the app the code belongs to. */
  deviceApp: { client_name: string; client_description?: string; client_logo?: string; scopes: string[] }
  /** The setup portal: the token from the link (memory only), what the server holds, and the code just sent. */
  setup: { token?: string; state?: SetupState; sent?: { requestId: string; masked: string } }
  /** The invitation's token and what accepting it answered. */
  invitation: {
    token: string
    joined?: { orgId: string; name: string; roles: string[] }
    error?: { title: string; message: string; otherAccount?: boolean }
  }
}

export interface FlowContext {
  oauth: OAuthParams
  identifier?: string
  tokens: { mfa?: string; signup?: string; password_change?: string; access?: string; refresh?: string }
  /** The client id of the request, for the counters and the captcha. */
  client: string
  data: Partial<FlowData>
}

export type FlowEvent = { type: 'submit' | 'resend' | 'back' | 'cancel'; value?: unknown }

/** What a step shows besides its fields. */
export interface StepStatus {
  /** A call is running. */
  pending: boolean
  /** The refusal's words, in the page's language. */
  error: string
  /** The last refusal was a network failure: the step keeps what the person typed. */
  network: boolean
  /** Counts refusals, so a step can clear a secret when one arrives. */
  failures: number
  /** A notice that is not an error (the lost-state notice); announced politely. */
  notice: string
  /** The countdown after a rate limit or a locked account. */
  lockout: { seconds: number; rateLimit: boolean } | null
  /** Seconds before another code can be asked for; 0 when it can. */
  resend: number
}

export interface StepCaptcha {
  /** Null unless the public sign-in experience says turnstile. */
  config: CaptchaConfig | null
  tokenRef: MutableRefObject<string>
  widgetRef: MutableRefObject<string | undefined>
}

export type StepProps = {
  ctx: FlowContext
  report: (event: FlowEvent) => void
  status: StepStatus
  captcha: StepCaptcha
  config: SignInOptions
  /** Which way the person came, for the slide. */
  direction: 'forward' | 'backward'
}

/** What `useFlow` keeps in `history.state` (and nothing else: no identifier, no token). */
export interface FlowHistoryState {
  v: 1
  flow: string
  step: string
}
