import { ApiError } from './api'
import { consoleErrorText } from './api/console'
import { CATALOGUES, getLocale } from './i18n'

/**
 * Server errors arrive in one shape, `{"error": "<code>", "message": "<English>", "retry_after"?: <seconds>}`
 * (docs/designs/flows-and-contracts.md §3). Pages branch on the code (`errorCode`) and show `describeError`, which
 * reads the code's words from the page's catalogue (`error.<code>` in `src/i18n/<lang>.ts`). The English `message`
 * is for logs; nothing here matches on it, except the console's older texts in `SERVER_TEXT`.
 */

/** The machine code in a server error body: `{"error":"code"}` or `{"error":{"code"}}` / `{"code"}`. */
export function errorCode(err: unknown): string | undefined {
  if (!(err instanceof ApiError)) return undefined
  const b = err.body && typeof err.body === 'object' ? (err.body as Record<string, unknown>) : {}
  if (typeof b.code === 'string') return b.code
  if (typeof b.error === 'string') return b.error
  if (b.error && typeof b.error === 'object') {
    const c = (b.error as Record<string, unknown>).code
    if (typeof c === 'string') return c
  }
  return undefined
}

/** Seconds the server asks the caller to wait: the body's `retry_after`, else the `Retry-After` header; or null. */
export function retryAfterSeconds(err: unknown): number | null {
  if (!(err instanceof ApiError)) return null
  const b = err.body && typeof err.body === 'object' ? (err.body as Record<string, unknown>) : {}
  if (typeof b.retry_after === 'number' && b.retry_after > 0) return b.retry_after
  return err.retryAfter && err.retryAfter > 0 ? err.retryAfter : null
}

/** "in 45 seconds", "in 3 minutes", "2 घंटे में": a wait of `seconds`, in the page's language. */
export function waitPhrase(seconds: number, locale: string = getLocale()): string {
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'always' })
  if (seconds < 90) return rtf.format(Math.max(1, Math.round(seconds)), 'second')
  const mins = Math.round(seconds / 60)
  if (mins < 90) return rtf.format(mins, 'minute')
  return rtf.format(Math.round(mins / 60), 'hour')
}

/** The catalogue's text for a key in the page's language, English included (`translate()` skips English). */
function catalogue(key: string): string | undefined {
  return CATALOGUES[getLocale()][key] ?? CATALOGUES.en[key]
}

/**
 * The words for an error code in the page's language, with `{wait}` filled from `retry_after` (or "later" when
 * the answer gave no wait), or undefined when the catalogue has no text for the code.
 */
export function codeText(code: string | undefined, err?: unknown): string | undefined {
  if (!code) return undefined
  const text = catalogue(`error.${code}`)
  if (!text) return undefined
  if (!text.includes('{wait}')) return text
  const wait = retryAfterSeconds(err)
  return text.replaceAll('{wait}', wait ? waitPhrase(wait) : catalogue('error.wait_later') ?? 'later')
}

/**
 * Older console texts (the wire shape `{"error": "<text>"}` of routes not yet on codes) that need rewording or a
 * next step. Most handler texts are written for people and are shown as sent.
 */
const SERVER_TEXT: Record<string, string> = {
  // Organizations (server 1cd372d): ownership moves only with a transfer.
  'Ownership moves with transfer-ownership, not an invitation': 'Owner cannot be given when adding or inviting someone. Add them first, then use Make owner.',
  'Ownership moves with transfer-ownership, not a role change': 'Owner cannot be set as a role. Use Make owner to transfer ownership.',
  // Console session revoke (server 433ed74): an unknown or already ended session is 404.
  'Session not found': 'That session has already ended.',
  // Bulk status (server 75ba999), before anything is changed.
  'A suspension needs a reason of at most 500 characters': 'Give a reason for the suspension, at most 500 characters.',
  'At most 100 users at a time': 'Select at most 100 users at a time.',
}

/** The readable text for a server text in `SERVER_TEXT`, else `undefined`. */
export function serverText(message: string | undefined): string | undefined {
  return message ? SERVER_TEXT[message] : undefined
}

/**
 * A message a person can act on, in the page's language where the catalogue has it. In order: the catalogue's
 * text for the code, the console's rewording, `SERVER_TEXT`, the server's own message, then `fallback`.
 */
export function describeError(err: unknown, fallback?: string): string {
  const otherwise = fallback ?? catalogue('error.unknown') ?? 'Something went wrong. Try again.'
  if (err instanceof ApiError) {
    const text = codeText(errorCode(err), err)
    if (text) return text
    if (err.status === 429) return codeText('rate_limited', err) ?? otherwise
    if (err.status >= 500 && /^HTTP \d+$/.test(err.message)) return otherwise
    return consoleErrorText(err.message) ?? serverText(err.message) ?? (err.message || otherwise)
  }
  if (err instanceof TypeError) return catalogue('error.network') ?? 'Could not reach the server. Check your connection and try again.'
  return err instanceof Error && err.message ? err.message : otherwise
}
