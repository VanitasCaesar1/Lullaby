import { tr } from '@/lib/i18n'
import type { PublicSignInExperience } from '@/lib/api-helpers'

/**
 * What the hosted sign-in page offers. It follows the server's public sign-in experience (GET /sign-in-experience),
 * the same for every app: which identifiers sign in, and whether the directory (LDAP) sign-in is on. An app's look
 * comes from its branding (lib/branding.ts), never from its client id.
 */
export type IdentifierType = 'phone' | 'email' | 'both'

export interface SignInOptions {
  identifierType: IdentifierType
  /** Offer "Sign in with SSO" (an organization's identity provider). */
  showSSO: boolean
  /** Offer the directory (LDAP) sign-in, when the server has it switched on. */
  showLDAP: boolean
  /** Offer "Create account": a new email address entered on the page leads to sign-up. */
  showRegister: boolean
}

/** Until the server answers (or when it cannot): email or phone, sign-up, no SSO, no directory. */
export const DEFAULT_SIGN_IN_OPTIONS: SignInOptions = {
  identifierType: 'both',
  showSSO: false,
  showLDAP: false,
  showRegister: true,
}

/** The options a public sign-in experience answer implies. Unknown or missing parts keep the defaults. */
export function signInOptions(exp: PublicSignInExperience | null | undefined): SignInOptions {
  if (!exp) return DEFAULT_SIGN_IN_OPTIONS
  const ids = new Set((exp.sign_in ?? []).map((m) => m?.identifier).filter((i): i is string => typeof i === 'string'))
  const phone = ids.has('phone')
  const email = ids.has('email') || ids.has('username')
  const identifierType: IdentifierType = phone && !email ? 'phone' : email && !phone ? 'email' : 'both'
  return {
    ...DEFAULT_SIGN_IN_OPTIONS,
    identifierType,
    showLDAP: exp.ldap_sign_in === true,
    // Only where an organization has single sign-on (or the console says always): elsewhere it leads nowhere.
    showSSO: exp.sso_button === true,
    // A client that signs people up by email code needs no second sign-up path.
    showRegister: exp.passwordless_sign_up !== true,
  }
}

/** What the identifier field says for each type, so the label never promises what the field refuses. */
export function identifierCopy(type: IdentifierType): { label: string; placeholder: string; empty: string } {
  if (type === 'phone') {
    return { label: tr('id.phone_label', "Phone number"), placeholder: '+1 415 555 0123', empty: tr('id.phone_empty', "Enter your phone number") }
  }
  if (type === 'email') {
    return { label: tr('id.email_label', "Email address"), placeholder: 'name@example.com', empty: tr('id.email_empty', "Enter your email address") }
  }
  return { label: tr('id.both_label', "Phone number or email address"), placeholder: tr('id.both_placeholder', "Email or phone"), empty: tr('id.both_empty', "Enter your phone number or email") }
}

/** A phone number as typed, with its country code: `+` and 8 to 15 digits once spaces, dashes and brackets go. */
export function normalizePhone(input: string): string | null {
  const trimmed = input.trim()
  if (!trimmed.startsWith('+')) return null
  const digits = trimmed.slice(1).replace(/[\s\-().]/g, '')
  return /^\d{8,15}$/.test(digits) ? `+${digits}` : null
}
