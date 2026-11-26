/**
 * Where a person lands after sign-in. A `redirect_to` comes from the address bar of whoever opens the sign-in link, so
 * it is attacker-controlled: only a path of this site is allowed (`/dashboard/queue?day=1`). Anything that could name
 * another host (`https://…`, `//host`, `/\host`, `javascript:`, a bare word) or smuggle a header (control characters)
 * becomes the fallback. The OUTPUT is checked too: dot segments collapse after the first look (`/.//host`,
 * `/%2e//host`, `/a/..//host` all become `//host`), so what is returned is the normalised path, and a result that
 * starts with `//` or holds a backslash (or an encoded one) is refused.
 */
export const DEFAULT_LANDING = '/dashboard';

const hasBackslash = (value: string): boolean => value.includes('\\');
/** The path part names a backslash, written or encoded: no app path needs one. */
const hasPathBackslash = (path: string): boolean => hasBackslash(path) || /%5c/i.test(path);

export function safeRedirectPath(value: unknown, options: { fallback?: string } = {}): string {
  const fallback = options.fallback ?? DEFAULT_LANDING;
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return fallback;
  // Control characters and spaces at either end (a browser strips them, so ` //host` would still leave the site).
  // eslint-disable-next-line no-control-regex -- the point is to refuse them
  if (/[\u0000-\u001f\u007f]/.test(value) || value !== value.trim()) return fallback;
  if (!value.startsWith('/') || value.startsWith('//') || hasBackslash(value)) return fallback;
  try {
    const parsed = new URL(value, 'https://site.invalid');
    if (parsed.origin !== 'https://site.invalid') return fallback;
    const { pathname } = parsed;
    if (!pathname.startsWith('/') || pathname.startsWith('//') || hasPathBackslash(pathname)) return fallback;
    return `${pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}
