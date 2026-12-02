/**
 * Where to go after signing in. A return-to is honoured only when it is a path on this origin
 * (no scheme, no host, no protocol-relative `//`), and never a sign-in page itself.
 */

import { pendingInvitePath } from '@/lib/api-helpers'
import { tr } from '@/lib/i18n'
import { oauthToSearch, type OAuthParams } from '@/lib/oauth'

const SIGN_IN_PAGES = /^\/(login|universal-login|register)(\/|$)/

/** The same-origin path in `raw`, or null when it is absent, foreign or a sign-in page. */
export function safeReturnTo(raw: string | null | undefined): string | null {
  if (!raw) return null
  const value = raw.trim()
  // Only a path: "/x". Reject "//host", "/\host" and anything with a scheme.
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return null
  try {
    const url = new URL(value, window.location.origin)
    if (url.origin !== window.location.origin) return null
    if (SIGN_IN_PAGES.test(url.pathname)) return null
    return `${url.pathname}${url.search}${url.hash}`
  } catch {
    return null
  }
}

/** The return-to of the current URL (`return_to`, or the older `redirect`), if it is safe. */
export function readReturnTo(search: string = window.location.search): string | null {
  const params = new URLSearchParams(search)
  return safeReturnTo(params.get('return_to')) ?? safeReturnTo(params.get('redirect'))
}

/**
 * The page to open after a sign-in that is not finishing an OAuth request: the return-to, else
 * an invitation opened while signed out, else `/` (which sends admins to the console and
 * everyone else to their account).
 */
export function postSignInPath(): string {
  return readReturnTo() ?? pendingInvitePath() ?? '/'
}

/** The hosted sign-in page, carrying where to come back to. */
export function signInPath(returnTo?: string | null, reason?: string | null): string {
  const params = new URLSearchParams()
  const back = safeReturnTo(returnTo)
  if (back && back !== '/') params.set('return_to', back)
  if (reason) params.set('reason', reason)
  const q = params.toString()
  return q ? `/universal-login?${q}` : '/universal-login'
}

/**
 * Where "Sign in again" goes after an SSO sign-in could not finish: the app's own request when the tab parked one
 * (the hosted page restarts it), else the sign-in page.
 */
export function ssoRestartPath(flow: { oauth: OAuthParams | null } | null): string {
  return flow?.oauth ? `/universal-login?${oauthToSearch(flow.oauth)}` : signInPath()
}

/** The current location as a return-to value. */
export function currentPath(): string {
  return `${window.location.pathname}${window.location.search}${window.location.hash}`
}

/** The note a sign-in page shows when it was opened because a session ended (`?reason=`). */
export function signedOutNotice(search: string = window.location.search): string {
  switch (new URLSearchParams(search).get('reason')) {
    case 'expired':
      return tr('session.expired', "Your session ended. Sign in again to continue.")
    case 'suspended':
      return tr('err.account_suspended', "This account is suspended. Contact support if you think this is a mistake.")
    case 'second_factor':
      return tr('session.second_factor', "The console needs a sign-in with your second factor. Sign in, then confirm with your authenticator app or passkey.")
    case 'console_session':
      return tr('session.console', "Sign in again to open the console.")
    default:
      return ''
  }
}

/**
 * The sign-in page for the consent request this address carries, coming back to it after: the request's `organization`
 * (whose brand the frame wears) and `ui_locales` (the page's language) go along, so the sign-in looks and reads like the
 * consent page.
 */
export function signInForConsent(): string {
  const url = new URL(signInPath(currentPath()), window.location.origin)
  const here = new URLSearchParams(window.location.search)
  for (const key of ['organization', 'ui_locales']) {
    const value = here.get(key)
    if (value) url.searchParams.set(key, value)
  }
  return `${url.pathname}${url.search}`
}
