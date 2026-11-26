/** A tiny method + path router over Web `Request`s, shared by the security routes and the passkey sign-in routes. */
import { guarded } from './answers';
import { guardRefusal } from './guard';

export interface RouteContext {
  request: Request;
  params: Record<string, string>;
  url: URL;
}

export type RouteHandler = (ctx: RouteContext) => Promise<Response>;

export interface RouteDef {
  method: 'GET' | 'POST' | 'DELETE';
  /** Path under the base, `:name` for a segment: `sessions/:id`. */
  path: string;
  handler: RouteHandler;
}

type Framework = Request | { request: Request };
export type FrameworkHandler = (arg: Framework, context?: unknown) => Promise<Response>;

export interface Router {
  basePath: string;
  /** Answers any request: 404 outside the base path or unknown under it, 405 for a wrong method. */
  handle: (request: Request) => Promise<Response>;
  /**
   * `{ GET, POST, DELETE }` for a route file. Each takes a bare `Request` (Next.js route handlers, which also pass a
   * context) or `{ request }` (TanStack Start server handlers).
   */
  handlers: { GET: FrameworkHandler; POST: FrameworkHandler; DELETE: FrameworkHandler };
}

const NO_STORE = { 'Cache-Control': 'no-store' };

export const notFound = (): Response => Response.json({ error: 'Not found.', code: 'not_found' }, { status: 404, headers: NO_STORE });

export function normalizeBase(basePath: string): string {
  const trimmed = basePath.replace(/\/+$/, '');
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function matchPath(pattern: string, segments: string[]): Record<string, string> | null {
  const parts = pattern.split('/');
  if (parts.length !== segments.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    const segment = segments[i]!;
    if (part.startsWith(':')) {
      try {
        params[part.slice(1)] = decodeURIComponent(segment);
      } catch {
        return null;
      }
    } else if (part !== segment) {
      return null;
    }
  }
  return params;
}

export function createRouter(basePath: string, routes: readonly RouteDef[], fallback = 'Something went wrong. Please try again.'): Router {
  const base = normalizeBase(basePath);

  const handle = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, '');
    if (pathname !== base && !pathname.startsWith(`${base}/`)) return notFound();
    const rest = pathname.slice(base.length).replace(/^\/+/, '');
    const segments = rest === '' ? [] : rest.split('/');

    const allowed: string[] = [];
    for (const route of routes) {
      const params = matchPath(route.path, segments);
      if (!params) continue;
      if (route.method !== request.method.toUpperCase()) {
        if (!allowed.includes(route.method)) allowed.push(route.method);
        continue;
      }
      const refusal = guardRefusal(request, { jsonOnlyPrefixes: [base] });
      if (refusal) return refusal;
      return guarded(fallback, () => route.handler({ request, params, url }));
    }
    if (allowed.length > 0) {
      return Response.json({ error: 'That method is not allowed here.', code: 'method_not_allowed' }, { status: 405, headers: { ...NO_STORE, Allow: allowed.join(', ') } });
    }
    return notFound();
  };

  const adapt: FrameworkHandler = (arg) => handle(arg instanceof Request ? arg : arg.request);
  return { basePath: base, handle, handlers: { GET: adapt, POST: adapt, DELETE: adapt } };
}
