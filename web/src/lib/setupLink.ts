/**
 * The setup-link portal's pure parts: reading and scrubbing the token fragment, the
 * words for each code the portal's routes answer with, the order of the wizard's steps, and a test result in plain
 * words. Server side: `crates/api/src/handlers/setup_portal.rs`, `setup_limits.rs`, `middleware.rs`
 * (`setup_middleware`).
 */

/** The token: `lsl_` and 43 base64url characters (256 bits). Anything else is not one. */
const TOKEN = /^lsl_[A-Za-z0-9_-]{43}$/

/** The token in a `#t=<token>` fragment, or null. Only the exact shape counts, so nothing else reaches a request. */
import { testReasonText } from './samlSp'
import { tr } from './i18n'
import { SetupError, type ScimStep } from './api/setup'

export function parseSetupFragment(hash: string): string | null {
  const value = new URLSearchParams(hash.replace(/^#/, '')).get('t')
  return value && TOKEN.test(value) ? value : null
}

/** The address with no fragment: what `history.replaceState` should leave in the bar once the token is in memory. */
export function scrubbedUrl(loc: { pathname: string; search: string; hash: string }): string {
  return `${loc.pathname}${loc.search}`
}

/** The words for each portal error code, in the page's language (lib/i18n.ts). */
function errorTexts(): Record<string, string> {
  return {
    setup_link_unavailable: tr('setup_err.link_unavailable', "This setup link is no longer available. Ask the organization that sent it for a new link."),
    setup_link_locked: tr('setup_err.link_locked', "Too many wrong codes. This link is locked for a while. Try again later, or ask the organization for a new link."),
    setup_code_invalid: tr('setup_err.code_invalid', "That code isn't right. Check the latest email and try again, or ask for a new code."),
    setup_session_required: tr('setup_err.session_required', "Your session ended. Open the setup link from your email again."),
    setup_fresh_locked: tr('setup_err.fresh_locked', "Too many wrong codes. Try again in an hour."),
    setup_rate_limited: tr('setup_err.rate_limited', "Too many requests. Wait a little and try again."),
    setup_mail_unavailable: tr('setup_err.mail_unavailable', "Couldn't send the code. Try again in a few minutes."),
    service_unavailable: tr('setup_err.service_unavailable', "This page is temporarily unavailable. Try again in a few minutes."),
    origin_refused: tr('setup_err.origin_refused', "This request didn't come from the setup page. Reload the page and try again."),
    intent_not_allowed: tr('setup_err.intent_not_allowed', "This setup link doesn't allow that step."),
    setup_domain_limit: tr('setup_err.domain_limit', "A setup link can add up to 10 domains."),
    domain_not_removable: tr('setup_err.domain_not_removable', "Only an unverified domain that you added can be removed."),
    domain_claimed_elsewhere: tr('setup_err.domain_claimed', "This domain is already verified by another organization."),
    draft_version_required: tr('setup_err.draft_changed', "The saved settings changed. Reload the page and try again."),
    draft_version_mismatch: tr('setup_err.draft_changed', "The saved settings changed. Reload the page and try again."),
    draft_not_editing: tr('setup_err.draft_not_editing', "The settings were already sent to the owners. Only an owner can discard them."),
    setup_link_test_draft_only: tr('setup_err.test_draft_only', "A setup link can test the saved settings, not the live connection."),
    sso_test_budget: tr('setup_err.test_budget', "You've used all test sign-ins for this hour. Try again later."),
    setup_fetch_daily_limit: tr('setup_err.fetch_daily_limit', "This link has fetched its limit for today. Try again tomorrow."),
    fresh_code_required: tr('setup_err.fresh_code_required', "Ask for a new code and enter it first. Then try again."),
    scim_unavailable: tr('setup_err.scim_unavailable', "Directory sync isn't switched on for this environment yet."),
    directory_not_observing: tr('setup_err.directory_not_observing', "The organization has already switched directory sync on. Ask an owner for a token."),
    directory_exists: tr('setup_err.directory_exists', "The organization already has a directory. You can make a token for it."),
    directory_not_found: tr('setup_err.directory_not_found', "The organization has no directory yet. Create it first."),
    token_limit: tr('setup_err.token_limit', "A directory holds two tokens at most. Revoke one first."),
    token_not_found: tr('setup_err.token_not_found', "That token isn't one this link made, so it can't be revoked here."),
    setup_scim_token_limit: tr('setup_err.scim_token_limit', "This link has made all the tokens it can. Ask an owner for a new link."),
  }
}

/** The words for a portal error code; an unknown, missing or inherited one reads as a general failure. */
export function setupErrorText(code: string | null | undefined): string {
  const texts = errorTexts()
  return (code && Object.prototype.hasOwnProperty.call(texts, code) && texts[code]) || tr('err.unknown', "Something went wrong. Try again.")
}

/** The words for what a portal call threw: its code's text, or the general failure for anything else. */
export function setupFailureText(err: unknown): string {
  return setupErrorText(err instanceof SetupError ? err.code : null)
}

/** The codes this file has words for, for tests. */
export const SETUP_ERROR_CODES: readonly string[] = [
  'setup_link_unavailable', 'setup_link_locked', 'setup_code_invalid', 'setup_session_required', 'setup_fresh_locked',
  'setup_rate_limited', 'setup_mail_unavailable', 'service_unavailable', 'origin_refused', 'intent_not_allowed',
  'setup_domain_limit', 'domain_not_removable', 'domain_claimed_elsewhere', 'draft_version_required',
  'draft_version_mismatch', 'draft_not_editing', 'setup_link_test_draft_only', 'sso_test_budget',
  'setup_fetch_daily_limit', 'fresh_code_required', 'scim_unavailable', 'directory_not_observing', 'directory_exists',
  'directory_not_found', 'token_limit', 'token_not_found', 'setup_scim_token_limit',
]

export type SetupStep = 'code' | 'domain' | 'connection' | 'test' | 'submit' | 'directory' | 'finish'

/**
 * The wizard's steps for a link's intents: the code first, then the steps the intents allow in a fixed order, then
 * finish. An intent this build does not serve (`audit_stream`) or does not know has no step. Directory sync (`scim`)
 * comes last: it needs nothing from the others.
 */
export function stepsFor(intents: readonly string[]): SetupStep[] {
  const steps: SetupStep[] = ['code']
  if (intents.includes('domain')) steps.push('domain')
  if (intents.includes('sso')) steps.push('connection', 'test', 'submit')
  if (intents.includes('scim')) steps.push('directory')
  steps.push('finish')
  return steps
}

/** Why the directory step cannot run, or null while it can (`GET /setup/state` → `scim.available`). */
export function scimStepNote(scim: ScimStep): string | null {
  if (scim.available) return null
  if (scim.reason === 'directory_not_observing') {
    return tr('setup.scim_observing', "The organization has already switched directory sync on, so this link can't make tokens for it. Ask an owner for a token.")
  }
  return tr('setup.scim_off', "Directory sync is not switched on for this environment yet, so there's nothing to do in this step. The owners can tell you when it is.")
}

/** The line under the token list about live tokens this link did not make, or null when there are none. */
export function otherTokensNote(n: number): string | null {
  if (n <= 0) return null
  return n === 1
    ? tr('setup.other_tokens_one', "1 more token was made elsewhere. You can't see or revoke it here.")
    : tr('setup.other_tokens', "{n} more tokens were made elsewhere. You can't see or revoke them here.", { n })
}

/** Live tokens a directory holds at most (the server's cap). */
export const MAX_LIVE_TOKENS = 2

/**
 * How many more tokens the directory can take: the cap less this link's live tokens and the ones other people made
 * (which the page counts but never describes).
 */
export function tokenSlots(d: { tokens: { revoked_at: string | null }[]; other_live_tokens: number }): number {
  const mine = d.tokens.filter((t) => !t.revoked_at).length
  return Math.max(0, MAX_LIVE_TOKENS - mine - d.other_live_tokens)
}

/** What a stored test result holds for the contact (no verdict: `GET /setup/sso/tests`). */
export interface TestResultView {
  status: string
  reason?: string | null
  email?: string | null
  attributes: string[]
  idp_mfa?: boolean | null
  /** The cipher the IdP used or that was refused, when the assertion was encrypted (a name only). */
  encryption_algorithm?: string | null
}

function failedReasons(): Record<string, string> {
  return {
    draft_changed: tr('setup.test_draft_changed', "The saved settings changed while the test was running. Run it again."),
    verification_failed: tr('setup.test_unverified', "Your identity provider answered, but the answer couldn't be verified. Check the certificate and the settings."),
    email_missing: tr('setup.test_email_missing', "Your identity provider didn't send an email address. Map the email attribute and try again."),
    subject_missing: tr('setup.test_subject_missing', "Your identity provider didn't send a stable user ID. Check the name ID or the subject claim."),
  }
}

/** A test result in plain words. It states what the identity provider sent, never what a sign-in would have done. */
export function testResultSummary(r: TestResultView): string {
  if (r.status === 'verified') {
    const n = r.attributes.length
    const attributes = n === 1 ? tr('setup.one_attribute', "1 attribute") : tr('setup.attributes', "{n} attributes", { n })
    const sent = r.email
      ? tr('setup.test_sent_email', "It sent {email} and {attributes}.", { email: r.email, attributes })
      : tr('setup.test_sent_address', "It sent an address and {attributes}.", { attributes })
    const mfa = tr('setup.test_mfa', "More than one factor: {answer}.", { answer: r.idp_mfa ? tr('common.yes', "yes") : tr('common.no', "no") })
    return `${tr('setup.test_worked', "The test sign-in worked.")} ${sent} ${mfa}`
  }
  const encryption = testReasonText(r.reason, r.encryption_algorithm)
  if (encryption) return encryption
  const reasons = failedReasons()
  const why = r.reason && Object.prototype.hasOwnProperty.call(reasons, r.reason) ? reasons[r.reason] : tr('setup.test_failed', "The test sign-in didn't work. Check the settings and try again.")
  return why
}
