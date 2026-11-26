/**
 * Which deployment this console is (Wave 4, V1). DEV and production are separate processes with separate
 * databases, so there is nothing to switch inside one console: it says which one it is and links to the other.
 */

export interface EnvironmentPeer {
  name: DeploymentName
  /** The other deployment's console, as configured (`PEER_CONSOLE_URL`). */
  url: string
}

export type DeploymentName = 'development' | 'production'

/** `GET /admin/environment`. */
export interface EnvironmentInfo {
  name: DeploymentName
  issuer: string
  version: string
  peer: EnvironmentPeer | null
}

export interface EnvironmentBadgeSpec {
  /** The short word in the badge. */
  label: 'DEV' | 'PROD'
  /** Production is `error` (red) so it is never mistaken for the sandbox; DEV is `warning`. */
  tone: 'warning' | 'error'
  /** The sentence for a tooltip and a screen reader. */
  description: string
}

export function environmentBadge(env: Pick<EnvironmentInfo, 'name'>): EnvironmentBadgeSpec {
  return env.name === 'production'
    ? { label: 'PROD', tone: 'error', description: 'Production: real accounts and real sign-ins' }
    : { label: 'DEV', tone: 'warning', description: 'Development: test accounts, nothing here is real' }
}

/** The product's default name (lib/product.ts); EnvironmentBadge passes the configured one. */
const BASE_TITLE = 'Lullaby'

/** The page title: `[DEV] <product>` on development, plain on production and while the environment is unknown. */
export function documentTitle(env: Pick<EnvironmentInfo, 'name'> | null, base: string = BASE_TITLE): string {
  return env && env.name !== 'production' ? `[DEV] ${base}` : base
}

/**
 * Where "Open production" / "Open DEV" goes. `PEER_CONSOLE_URL` may be just the origin; the console lives at
 * `/dashboard`, so an empty path gets it. Returns null for anything that is not an https URL.
 */
export function peerConsoleHref(peer: EnvironmentPeer | null): string | null {
  if (!peer) return null
  try {
    const url = new URL(peer.url)
    if (url.protocol !== 'https:') return null
    if (url.pathname === '/' || url.pathname === '') url.pathname = '/dashboard'
    return url.toString()
  } catch {
    return null
  }
}

export function peerLabel(peer: EnvironmentPeer): string {
  return peer.name === 'production' ? 'Open production' : 'Open DEV'
}
