/**
 * Handing a finished sign-in back to a desktop app (design: docs/designs/native-app-sign-in-handoff.md).
 *
 * A desktop app gets its code through its own link (`treato-clinic://auth/callback?code=…`). Jumping there straight
 * after the sign-in's requests leaves the page unchanged, and the browser may block or question a jump that no click
 * started. So for the desktop apps below, the sign-in ends on /signed-in instead: "You're signed in" and a button
 * that opens the app. Every other client and link keeps the direct jump (mobile in-app browser sessions need it).
 *
 * The link holds the code, so it lives only in this module's memory: never in the address, history or storage.
 * A reload forgets it, and the page then has nothing to replay.
 */

export interface DesktopApp {
  clientId: string
  name: string
  /** The app's own link scheme, with the colon. Only links that start with it are opened from the page. */
  scheme: string
  downloadUrl: string
}

const DESKTOP_APPS: DesktopApp[] = [
  {
    clientId: 'treato-clinic-desktop',
    name: 'Treato Clinic',
    scheme: 'treato-clinic:',
    downloadUrl: 'https://clinic.treatoapp.com/#platforms',
  },
]

/** The desktop app the page may hand `url` to: a listed client, and its own scheme. The server has already matched
 * the link exactly against the client's registered list; this is a second guard, since the console accepts any URI
 * with a colon. */
export function handoffApp(clientId: string, url: string): DesktopApp | null {
  const app = DESKTOP_APPS.find((candidate) => candidate.clientId === clientId)
  return app && url.toLowerCase().startsWith(app.scheme) ? app : null
}

export function desktopApp(clientId: string): DesktopApp | null {
  return DESKTOP_APPS.find((app) => app.clientId === clientId) ?? null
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
