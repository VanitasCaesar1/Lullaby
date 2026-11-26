/**
 * "Open <app>" on the account page (enterprise SSO design §A.1 step 6). A person who signed in from their
 * organization's IdP portal lands here, not in the app, so the page links to the app the organization's SAML
 * connection names. The server sends `sso_app` on the profile of a session bound to that organization: the client's
 * name and the origin of its first redirect URI.
 */

export interface SsoApp {
  name: string
  url: string
}

export interface OpenAppLink {
  label: string
  href: string
}

/** The longest app name shown; anything longer is a different thing than a name. */
const MAX_NAME_LENGTH = 80

/**
 * The link to show, or `null` for nothing. The page does not trust the field blindly: an address that is not
 * `http` or `https` (a `javascript:` URL in a client's redirect list, say) or a blank name shows no link.
 * The link goes to the address's origin, whatever path came with it.
 */
export function openAppLink(app: SsoApp | null | undefined): OpenAppLink | null {
  const name = app?.name?.trim()
  if (!app || !name || name.length > MAX_NAME_LENGTH) return null
  let url: URL
  try {
    url = new URL(app.url)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  return { label: `Open ${name}`, href: url.origin }
}
