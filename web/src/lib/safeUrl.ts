/**
 * The one check every address from the server passes before the page puts it in an `href` or a `src`: an app's logo,
 * privacy policy and terms, a brand's images and links, a terms notice, the device page's logo, the console's lists.
 * The server checks these when they are saved and again when it serves them; this is the third check, so a value that
 * got past both (an old row, a proxy, a bug) still cannot become a `javascript:` link on the identity origin.
 *
 * Allowed: an absolute `https:` URL; a path on this site (`/legal/terms`, an uploaded brand asset
 * `/branding/assets/<hash>.<ext>`), but not `//host` or `/\host`, which browsers read as another site; an absolute URL
 * on this page's own origin (`http://localhost:5173/...` while developing). Never credentials, whitespace, control
 * characters or backslashes, and nothing longer than 2048 characters. Anything else is `null`: show no link or image.
 */

const MAX_LENGTH = 2048

/** Whitespace, control characters and backslashes anywhere in the address (after the ends are trimmed). */
const UNSAFE_CHARS = /[\s\u0000-\u001f\u007f-\u009f\\]/

export function safeUrl(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const v = value.trim()
  if (!v || v.length > MAX_LENGTH || UNSAFE_CHARS.test(v)) return null
  if (v.startsWith('/')) return v.startsWith('//') ? null : v
  let url: URL
  try {
    url = new URL(v)
  } catch {
    return null
  }
  if (url.username || url.password) return null
  if (url.protocol === 'https:' && url.hostname) return url.href
  const own = typeof window !== 'undefined' ? window.location.origin : null
  if (own && own !== 'null' && url.origin === own) return url.href
  return null
}
