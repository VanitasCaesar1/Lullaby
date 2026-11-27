/**
 * The text for each public code a refused SSO navigation lands with (`/sign-in/sso#e=<code>`, server
 * `sso::public_sso_code`). The server never sends the internal reason; an unknown code reads as `sso_failed`.
 */

import { tr } from '@/lib/i18n'

/** The words for each code, in the page's language (lib/i18n.ts). */
function ssoErrorTexts(): Record<string, string> {
  return {
    sso_invalid_state: tr('sso_err.invalid_state', "This sign-in link has expired or was opened in another browser. Start the sign-in again."),
    sso_provider_error: tr('sso_err.provider_error', "Your organization's sign-in service didn't finish the sign-in. Try again."),
    sso_unavailable: tr('sso_err.unavailable', "Single sign-on is unavailable right now. Try again in a few minutes."),
    sso_not_configured: tr('sso_err.not_configured', "Single sign-on isn't set up for this organization. Contact your IT team."),
    sso_email_missing: tr('sso_err.email_missing', "Your organization's sign-in service didn't send your email address. Contact your IT team."),
    sso_domain_not_allowed: tr('sso_err.domain_not_allowed', "This email address isn't part of the organization. Sign in with your work email."),
    sso_email_unverified: tr('sso_err.email_unverified', "Your organization's sign-in service hasn't verified this email address. Contact your IT team."),
    sso_membership_suspended: tr('sso_err.membership_suspended', "Your access to this organization is suspended. Contact your organization's admin."),
    sso_account_inactive: tr('err.account_inactive', "This account can't sign in. Contact support."),
    sso_not_member: tr('sso_err.not_member', "You're not a member of this organization. Ask its admin to invite you."),
    sso_not_provisioned: tr('sso_err.not_provisioned', "Your organization hasn't given you access yet. Contact your IT team."),
    sso_deprovisioned: tr('sso_err.deprovisioned', "Your organization has removed your access. Contact your IT team."),
    sso_link_unverified: tr('sso_err.link_unverified', "This email address isn't verified on your account. Sign in another way and verify it first."),
    sso_link_ambiguous: tr('sso_err.link_ambiguous', "More than one account uses this email address. Contact support."),
    sso_link_paused: tr('sso_err.link_paused', "Linking accounts through single sign-on is paused for this organization. Try again in an hour."),
    sso_busy: tr('sso_err.busy', "Single sign-on is busy right now. Try again in a few minutes."),
    idp_mfa_required: tr('sso_err.idp_mfa_required', "Your organization requires a second step at its sign-in service. Sign in again and complete it."),
    sso_session_org_bound: tr('sso_err.session_org_bound', "This sign-in only works inside your organization."),
    invalid_handoff: tr('sso_err.invalid_handoff', "Couldn't finish this sign-in. Start the sign-in again."),
    invalid_proof: tr('sso_err.invalid_proof', "That didn't work. Try again."),
    proof_attempts_exceeded: tr('sso_err.attempts_exceeded', "Too many attempts. Try again later."),
    proof_pending_expired: tr('sso_err.pending_expired', "This step took too long. Start the sign-in again."),
    sso_required: tr('sso_err.required', "Your organization requires single sign-on."),
    sso_failed: tr('sso_err.failed', "Couldn't sign you in with single sign-on. Try again."),
  }
}

/** The heading of a single sign-on that ended in a refusal. */
export function ssoNotFinished(): string {
  return tr('sso.not_finished', "Couldn't finish single sign-on")
}

/** The text for a public SSO error code; unknown or missing codes read as a general failure. */
export function ssoErrorText(code: string | null | undefined): string {
  const texts = ssoErrorTexts()
  return (code && Object.prototype.hasOwnProperty.call(texts, code) && texts[code]) || texts.sso_failed
}

export function ssoErrorFromHash(hash: string): string | null {
  const value = new URLSearchParams(hash.replace(/^#/, '')).get('e')
  return value && /^[a-z_]{1,64}$/.test(value) ? value : null
}

/** The public codes this page knows (the keys of `ssoErrorTexts`; a test keeps them in step). */
export const SSO_ERROR_CODES: readonly string[] = [
  'sso_invalid_state', 'sso_provider_error', 'sso_unavailable', 'sso_not_configured', 'sso_email_missing',
  'sso_domain_not_allowed', 'sso_email_unverified', 'sso_membership_suspended', 'sso_account_inactive', 'sso_not_member',
  'sso_not_provisioned', 'sso_deprovisioned', 'sso_link_unverified', 'sso_link_ambiguous', 'sso_link_paused', 'sso_busy',
  'idp_mfa_required', 'sso_session_org_bound', 'invalid_handoff', 'invalid_proof', 'proof_attempts_exceeded',
  'proof_pending_expired', 'sso_required', 'sso_failed',
]

/** What the fragment of `/sign-in/sso` and `/sign-in/sso-confirm` carries (design §A.1 step 3). */
export type SsoHash =
  | { kind: 'handoff'; secret: string }
  | { kind: 'proof'; secret: string }
  | { kind: 'error'; code: string }
  | { kind: 'none' }

/** A secret is 43 base64url characters; the bounds are loose so a longer one later still reads, and anything else is not ours. */
const SECRET_PATTERN = /^[A-Za-z0-9_-]{16,128}$/

/**
 * The one thing in a fragment: `#h=<handoff secret>` (a finished sign-in), `#p=<pending link secret>` (a sign-in that
 * needs the first-link proof) or `#e=<public code>` (a refusal). An error wins over a secret; a malformed value is
 * `none`, which the pages show as an expired link.
 */
export function parseSsoHash(hash: string): SsoHash {
  const params = new URLSearchParams(hash.replace(/^#/, ''))
  const code = ssoErrorFromHash(hash)
  if (code) return { kind: 'error', code }
  const handoff = params.get('h')
  if (handoff && SECRET_PATTERN.test(handoff)) return { kind: 'handoff', secret: handoff }
  const proof = params.get('p')
  if (proof && SECRET_PATTERN.test(proof)) return { kind: 'proof', secret: proof }
  return { kind: 'none' }
}
