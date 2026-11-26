/**
 * The guard for routes that carry a session cookie (identity programme W3.4 review).
 *
 * - A state-changing request (not GET, HEAD or OPTIONS) to ANY path must come from this site. The router decodes the
 *   path (`/%61pi/auth/password` is `/api/auth/password`), so a guard that decides by looking at path text can be
 *   walked around, and a POST to a page has no business coming from another site either. `crossOriginRefusal`: a named
 *   `Origin` must be this host, `null` and junk are refused, no `Origin` falls back to `Sec-Fetch-Site`, never to
 *   `Referer`. Without it a page on another site could post JSON as `text/plain` and sign the desk in to the
 *   attacker's account (login CSRF), and a sibling subdomain (`SameSite` counts it as the same site) could sign it out.
 * - Under the JSON-only prefixes a request with a body must say it is JSON; a cross-site form can only send form or
 *   text types. The path is computed the way a router decodes it, lower-cased, doubled slashes collapsed.
 *
 * A request with neither `Origin` nor `Sec-Fetch-Site` is not a browser page (a script, a health check, a test) and
 * holds no cookie of a person who did not give it, so it passes.
 */
export const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);

function firstValue(header: string | null): string {
  return (header ?? '').split(',')[0]!.trim().toLowerCase();
}

/** The host the browser typed: the one a proxy in front of this server forwards, else `Host`, else the URL's. */
export function publicHost(request: Request): string {
  return firstValue(request.headers.get('x-forwarded-host')) || firstValue(request.headers.get('host')) || new URL(request.url).host.toLowerCase();
}

export function isSameOrigin(request: Request): boolean {
  if (SAFE_METHODS.has(request.method.toUpperCase())) return true;
  const origin = request.headers.get('origin');
  if (origin !== null) {
    try {
      return new URL(origin).host.toLowerCase() === publicHost(request);
    } catch {
      return false; // `null` (a sandboxed page, a redirect chain) or junk
    }
  }
  const site = request.headers.get('sec-fetch-site');
  return site === null || site === 'same-origin' || site === 'none';
}

export const CROSS_ORIGIN_MESSAGE = 'This request did not come from this site.';

/** The 403 to answer with when `isSameOrigin` is false, else null. */
export function crossOriginRefusal(request: Request): Response | null {
  if (isSameOrigin(request)) return null;
  return Response.json({ error: CROSS_ORIGIN_MESSAGE, code: 'CROSS_ORIGIN' }, { status: 403, headers: { 'Cache-Control': 'no-store' } });
}

/** Control characters and a few unsafe ones are re-encoded after decoding, as routers do. */
// eslint-disable-next-line no-control-regex -- the point is to match them
const PATH_UNSAFE = /[\x00-\x1f\x7f"<>`{}]/g;

function decodeSegment(segment: string): string {
  let decoded: string;
  try {
    decoded = decodeURI(segment);
  } catch {
    decoded = segment.replaceAll(/%[0-9A-F]{2}/gi, (match) => {
      try {
        return decodeURI(match);
      } catch {
        return match;
      }
    });
  }
  return decoded.replace(PATH_UNSAFE, (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'));
}

/**
 * The path as a router sees it: each escape of the URL's pathname decoded except `%25` and `%5C`, a leading `//`
 * collapsed, then lower-cased with doubled slashes collapsed. Written out here rather than imported from a router
 * so one guard serves TanStack Start and Next.js.
 */
export function routedPath(request: Request): string {
  const raw = new URL(request.url.replace('\\', '%5C')).pathname;
  let result = '';
  let cursor = 0;
  const re = /%25|%5C/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(raw)) !== null) {
    result += decodeSegment(raw.slice(cursor, match.index)) + match[0];
    cursor = re.lastIndex;
  }
  result += decodeSegment(cursor ? raw.slice(cursor) : raw);
  if (result.startsWith('//')) result = '/' + result.replace(/^\/+/, '');
  // the router builds a URL from the decoded path again, which re-encodes what a URL must not hold
  result = new URL(result, 'http://localhost').pathname;
  return result.toLowerCase().replace(/\/{2,}/g, '/');
}

const JSON_TYPE = /^application\/json\s*(;|$)/i;

function unsupportedMediaType(): Response {
  return Response.json(
    { error: 'This request must be sent as JSON.', code: 'UNSUPPORTED_MEDIA_TYPE' },
    { status: 415, headers: { 'Cache-Control': 'no-store' } },
  );
}

/**
 * Whether the request says it has a body. Read from the headers: the Fetch `Request.body` of a node server request is
 * a stream even for an empty POST, and `fetch(url, { method: 'POST' })` sends `Content-Length: 0`.
 */
function hasBody(request: Request): boolean {
  const length = request.headers.get('content-length');
  return (length !== null && length.trim() !== '0') || request.headers.has('transfer-encoding');
}

export interface GuardOptions {
  /** Paths (and everything under them) whose bodies must be JSON, e.g. `['/api/auth']`. */
  jsonOnlyPrefixes?: readonly string[];
}

/** The refusal for this request, or null to let it through. */
export function guardRefusal(request: Request, options: GuardOptions = {}): Response | null {
  if (SAFE_METHODS.has(request.method.toUpperCase())) return null;
  const crossOrigin = crossOriginRefusal(request);
  if (crossOrigin) return crossOrigin;
  const prefixes = options.jsonOnlyPrefixes ?? [];
  if (prefixes.length > 0) {
    const path = routedPath(request);
    const under = prefixes.some((prefix) => {
      const p = prefix.toLowerCase().replace(/\/+$/, '');
      return path === p || path.startsWith(p + '/');
    });
    if (under) {
      const type = request.headers.get('content-type') ?? '';
      if (type ? !JSON_TYPE.test(type) : hasBody(request)) return unsupportedMediaType();
    }
  }
  return null;
}
