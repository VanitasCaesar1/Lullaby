export interface CookieOptions {
  maxAge: number;
  secure: boolean;
  path?: string;
  sameSite?: 'Lax' | 'Strict';
  httpOnly?: boolean;
  /** A `Domain` attribute. Only for clearing a cookie some other page set with one; never for a cookie this app writes. */
  domain?: string;
}

/** A `Set-Cookie` value. `HttpOnly` and `SameSite=Lax` unless told otherwise. */
export function serializeCookie(name: string, value: string, options: CookieOptions): string {
  const parts = [`${name}=${value}`];
  if (options.httpOnly !== false) parts.push('HttpOnly');
  if (options.secure) parts.push('Secure');
  if (options.domain) parts.push(`Domain=${options.domain}`);
  parts.push(`SameSite=${options.sameSite ?? 'Lax'}`, `Path=${options.path ?? '/'}`, `Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  return parts.join('; ');
}

/** Every value the request's `Cookie` header holds under `name` (a name that appears twice has two). */
export function readCookieValues(request: Request, name: string): string[] {
  const values: string[] = [];
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) values.push(part.slice(eq + 1).trim());
  }
  return values;
}

/** Whether this is a production build: cookies are then `Secure`. */
export function inProduction(): boolean {
  return typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
}

/** A copy of `response` with `Set-Cookie` values added (a fetched response has immutable headers). */
export function withCookies(response: Response, cookies: string[]): Response {
  if (cookies.length === 0) return response;
  const headers = new Headers(response.headers);
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
