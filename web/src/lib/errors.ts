import { ApiError } from './api'
import { consoleErrorText } from './api/console'

/** "in 45 seconds", "in 3 minutes" for a Retry-After of `seconds`. */
export function waitText(seconds: number): string {
  if (seconds < 90) return `in ${Math.max(1, Math.round(seconds))} seconds`
  const mins = Math.round(seconds / 60)
  if (mins < 90) return `in ${mins} minutes`
  return `in ${Math.round(mins / 60)} hours`
}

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

/**
 * Server texts (the wire shape is `{"error": "<text>"}`) that need rewording or a next step. Most handler texts are
 * written for people and are shown as sent; these are codes, or name a route instead of what to do.
 */
const SERVER_TEXT: Record<string, string> = {
  // Sign-in to cookie exchange (server 647938a): only the hosted sign-in's session becomes a browser session.
  invalid_session: 'Your sign-in could not be completed. Sign in again.',
  origin_refused: 'The request was refused. Reload the page and try again.',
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
 * A message a person can act on. A 429 says when to try again (the server's Retry-After); the console refusals and
 * the texts in `SERVER_TEXT` are reworded; other errors keep the server's own text, which the handlers write for
 * people.
 */
export function describeError(err: unknown, fallback = 'Something went wrong. Try again.'): string {
  if (err instanceof ApiError) {
    if (err.status === 429) {
      return err.retryAfter
        ? `Too many attempts. Try again ${waitText(err.retryAfter)}.`
        : 'Too many attempts. Wait a few minutes and try again.'
    }
    if (err.status >= 500 && /^HTTP \d+$/.test(err.message)) return fallback
    return consoleErrorText(err.message) ?? serverText(err.message) ?? (err.message || fallback)
  }
  if (err instanceof TypeError) return 'Could not reach the server. Check your connection and try again.'
  return err instanceof Error && err.message ? err.message : fallback
}
