import { bytesToBase64url } from './base64url';
import { inProduction, readCookieValues, serializeCookie } from './cookies';

/**
 * Binds the hosted sign-in's `state` to the browser that started it. The start route puts a random value in the
 * sealed state and in this cookie; the callback finishes only when both agree. Without it, anyone could start a
 * sign-in, stop before the callback and hand the callback link (their `code` and `state`) to a victim, who would be
 * signed in to the attacker's account (login CSRF).
 *
 * Cookie tossing: a sibling subdomain can set a cookie for the whole parent domain, and a cookie with the same name
 * would otherwise stand in for ours. So where the page is Secure the cookie is `__Host-` prefixed (`Path=/`, `Secure`,
 * no `Domain`: a browser refuses to let any other host set or replace one), and a request that carries the cookie
 * name more than once is refused outright. Where it is not (dev on http://localhost, which browsers refuse
 * `__Host-` cookies on) the plain name and `devPath` are used.
 *
 * The redirect URI must be on the host where the sign-in starts: the cookie belongs to that host only.
 */
export interface OauthBindingOptions {
  /** The base cookie name, e.g. `example_portal_oauth`. */
  name: string;
  /** Secure cookies (default: `NODE_ENV === 'production'`). */
  secure?: boolean;
  /** The cookie's path where it is not Secure (default `/`). */
  devPath?: string;
  /** How long it lives (default 600 s: a slow sign-in with a code from a message, not lingering). */
  seconds?: number;
}

export interface OauthBinding {
  readonly cookieName: string;
  /** A new random binding and the `Set-Cookie` that holds it. */
  start: () => { value: string; setCookie: string };
  header: (value: string) => string;
  clear: () => string;
  /** The binding cookie's value, or undefined when it is absent or appears more than once. */
  read: (request: Request) => string | undefined;
  /** Whether the state's binding and the cookie's value are the same non-empty string (constant time). */
  same: (fromState: unknown, fromCookie: string | undefined) => boolean;
}

export function createOauthBinding(options: OauthBindingOptions): OauthBinding {
  const secure = options.secure ?? inProduction();
  const cookieName = secure ? `__Host-${options.name}` : options.name;
  const seconds = options.seconds ?? 600;
  const cookie = (value: string, maxAge: number): string =>
    serializeCookie(cookieName, value, { maxAge, secure, path: secure ? '/' : (options.devPath ?? '/') });

  return {
    cookieName,
    start() {
      const value = bytesToBase64url(crypto.getRandomValues(new Uint8Array(32)));
      return { value, setCookie: cookie(value, seconds) };
    },
    header: (value) => cookie(value, seconds),
    clear: () => cookie('', 0),
    read(request) {
      const values = readCookieValues(request, cookieName);
      return values.length === 1 ? values[0] : undefined;
    },
    same(fromState, fromCookie) {
      if (typeof fromState !== 'string' || !fromState || !fromCookie || fromState.length !== fromCookie.length) return false;
      let diff = 0;
      for (let i = 0; i < fromState.length; i++) diff |= fromState.charCodeAt(i) ^ fromCookie.charCodeAt(i);
      return diff === 0;
    },
  };
}
