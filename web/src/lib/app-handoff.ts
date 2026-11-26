/**
 * Handing a finished sign-in back to a desktop app.
 *
 * A desktop app gets its code through its own link (`acme-desktop://auth/callback?code=…`). Jumping there straight
 * after the sign-in's requests leaves the page unchanged, and the browser may block or question a jump that no click
 * started. So when the app's redirect is a link of its own (not http or https) and the browser is on a computer, the
 * sign-in ends on /signed-in instead: "You're signed in" and a button that opens the app. Phones and tablets keep the
 * direct jump: their in-app browser sessions (ASWebAuthenticationSession, Custom Tabs) catch the link themselves.
 *
 * The link holds the code, so it lives only in this module's memory: never in the address, history or storage.
 * A reload forgets it, and the page then has nothing to replay.
 */

const MOBILE_UA = /Android|iPhone|iPad|iPod|Mobile/i
const DANGEROUS_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:', 'about:'])

/** The link's scheme, lower-cased with its colon, or null when it has none. */
function schemeOf(url: string): string | null {
  const m = /^([a-z][a-z0-9+.-]*:)/i.exec(url.trim())
  return m ? m[1].toLowerCase() : null
}

/**
 * Whether the page should hand `url` to a desktop app through /signed-in: a link with the app's own scheme (the
 * server has already matched it exactly against the client's registered redirect URIs), opened on a computer.
 */
export function shouldHandOff(url: string, userAgent: string): boolean {
  const scheme = schemeOf(url)
  if (!scheme || scheme === 'http:' || scheme === 'https:' || DANGEROUS_SCHEMES.has(scheme)) return false
  return !MOBILE_UA.test(userAgent)
}

export interface HeldHandoff {
  url: string
  clientId: string
  /** When the code was issued (ms); it lives 5 minutes on the server. */
  at: number
}

let held: HeldHandoff | null = null

export function holdHandoff(handoff: HeldHandoff): void {
  held = handoff
}

export function heldHandoff(): HeldHandoff | null {
  return held
}

/** The code lives 5 minutes; the page stops offering it a little before. */
export const HANDOFF_OPEN_MS = 4.5 * 60_000

/**
 * What /signed-in shows: `open` (signed in, button), `refused` (the link carries the app's `error`), `expired`
 * (the code is too old to work) or `none` (nothing held: reloaded, or opened directly).
 */
export function handoffView(handoff: HeldHandoff | null, now: number): 'none' | 'open' | 'refused' | 'expired' {
  if (!handoff) return 'none'
  if (hasError(handoff.url)) return 'refused'
  return now - handoff.at >= HANDOFF_OPEN_MS ? 'expired' : 'open'
}

function hasError(url: string): boolean {
  const query = url.split('?')[1]?.split('#')[0] ?? ''
  return new URLSearchParams(query).has('error')
}
