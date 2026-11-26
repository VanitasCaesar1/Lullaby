/**
 * The text for each public code a refused SSO navigation lands with (`/sign-in/sso#e=<code>`, server
 * `sso::public_sso_code`). The server never sends the internal reason; an unknown code reads as `sso_failed`.
 */

const SSO_ERROR_TEXT: Record<string, string> = {
  sso_invalid_state: 'This sign-in link has expired or was opened in another browser. Start the sign-in again.',
  sso_provider_error: 'Your organization\'s sign-in service did not complete the sign-in. Try again.',
  sso_unavailable: 'Single sign-on is unavailable right now. Try again in a few minutes.',
  sso_not_configured: 'Single sign-on is not set up for this organization. Contact your IT team.',
  sso_email_missing: 'Your organization\'s sign-in service did not send your email address. Contact your IT team.',
  sso_domain_not_allowed: 'This email address is not part of the organization. Sign in with your work email.',
  sso_email_unverified: 'Your organization\'s sign-in service has not verified this email address. Contact your IT team.',
  sso_membership_suspended: 'Your access to this organization is suspended. Contact your organization\'s admin.',
  sso_account_inactive: 'This account cannot sign in. Contact support.',
  sso_not_member: 'You are not a member of this organization. Ask its admin to invite you.',
  sso_not_provisioned: 'Your organization has not given you access yet. Contact your IT team.',
  sso_deprovisioned: 'Your organization has removed your access. Contact your IT team.',
  sso_link_unverified: 'This email address is not verified on your Treato account. Sign in another way and verify it first.',
  sso_link_ambiguous: 'More than one Treato account uses this email address. Contact support.',
  sso_link_paused: 'Linking accounts through single sign-on is paused for this organization. Try again in an hour.',
  sso_busy: 'Single sign-on is busy right now. Try again in a few minutes.',
  idp_mfa_required: 'Your organization requires a second step at its sign-in service. Sign in again and complete it.',
  sso_session_org_bound: 'This sign-in only works inside your organization.',
  sso_not_for_health: 'Sign in to Treato Health with your phone number.',
  invalid_handoff: 'This sign-in could not be finished. Start the sign-in again.',
  invalid_proof: 'That did not work. Try again.',
  proof_attempts_exceeded: 'Too many attempts. Try again later.',
  proof_pending_expired: 'This step took too long. Start the sign-in again.',
  sso_required: 'Your organization requires single sign-on.',
  sso_failed: 'Single sign-on did not work. Try again.',
}

/** The text for a public SSO error code; unknown or missing codes read as a general failure. */
export function ssoErrorText(code: string | null | undefined): string {
  return (code && Object.prototype.hasOwnProperty.call(SSO_ERROR_TEXT, code) && SSO_ERROR_TEXT[code]) || SSO_ERROR_TEXT.sso_failed
}

/** The code in a refusal fragment (`#e=<code>`), or null. Only lower-case letters and `_` are a code. */
export function ssoErrorFromHash(hash: string): string | null {
  const value = new URLSearchParams(hash.replace(/^#/, '')).get('e')
  return value && /^[a-z_]{1,64}$/.test(value) ? value : null
}

/** The public codes this page knows, for tests. */
export const SSO_ERROR_CODES: readonly string[] = Object.keys(SSO_ERROR_TEXT)

/** What the fragment of `/sign-in/sso` and `/sign-in/sso-confirm` carries (design §A.1 step 3, §A.11). */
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
