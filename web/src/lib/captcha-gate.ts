/**
 * The one way a hosted page spends a Turnstile token on a gated request.
 *
 * A token is single use and expires, so a page takes the widget's current token, clears it, makes the
 * request and resets the widget. With no captcha configured the request goes out with no token.
 * No DOM here: the widget's reset is passed in, so the rules are unit-tested (`captcha-gate.test.ts`).
 */

import { tr } from '@/lib/i18n'

/** What a request says while the widget has no token yet, in the page's language. */
export function captchaPending(): string {
  return tr('captcha.pending', "Finishing the security check. Try again in a moment.")
}

export interface CaptchaRefs {
  /** Whether the public sign-in experience says turnstile. */
  enabled: boolean
  /** The widget writes its current token here. */
  tokenRef: { current: string }
  /** Called after the request, win or lose, so the widget makes a new token. */
  reset: () => void
}

/** Run `call` with the current token (none when captcha is off). Throws `captchaPending()` while the widget has none. */
export async function runWithCaptcha<T>(refs: CaptchaRefs, call: (token?: string) => Promise<T>): Promise<T> {
  if (!refs.enabled) return call(undefined)
  const token = refs.tokenRef.current
  if (!token) throw new Error(captchaPending())
  refs.tokenRef.current = ''
  try {
    return await call(token)
  } finally {
    refs.reset()
  }
}
