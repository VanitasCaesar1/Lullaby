// A fake app BFF behind `fetch`, for the ui tests: "METHOD /path" (query excluded) → an answer or a function.
export interface BffCall {
  method: string;
  url: string;
  path: string;
  headers: Record<string, string>;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
  credentials?: RequestCredentials;
}

export type BffAnswer = { status?: number; body?: unknown; headers?: Record<string, string> };
export type BffRoute = BffAnswer | ((call: BffCall) => BffAnswer | Promise<BffAnswer>);

export const BASE = '/api/auth/security';

export function fakeBff(routes: Record<string, BffRoute>) {
  const calls: BffCall[] = [];
  const handlers = { ...routes };
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => (headers[k.toLowerCase()] = v));
    const call: BffCall = {
      method: (init?.method ?? 'GET').toUpperCase(),
      url,
      path: url.split('?')[0]!,
      headers,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
      credentials: init?.credentials,
    };
    calls.push(call);
    const route = handlers[`${call.method} ${call.path.replace(BASE, '')}`];
    const answer = route === undefined ? { status: 404, body: { error: 'no route', code: 'not_found' } } : typeof route === 'function' ? await route(call) : route;
    const status = answer.status ?? 200;
    return new Response(status === 204 ? null : JSON.stringify(answer.body ?? {}), { status, headers: { 'content-type': 'application/json', ...answer.headers } });
  }) as typeof globalThis.fetch;
  return {
    fetch,
    calls,
    set: (key: string, route: BffRoute) => {
      handlers[key] = route;
    },
    callsTo: (key: string) => calls.filter((c) => `${c.method} ${c.path.replace(BASE, '')}` === key),
  };
}

export const device = (overrides: Record<string, unknown> = {}) => ({
  id: 's-1',
  is_current: false,
  device_name: null,
  browser: 'Chrome',
  os: 'Windows',
  city: 'Pune',
  country: 'IN',
  location: 'Pune, IN',
  ip_address: '1.2.3.4',
  created_at: '2027-02-01T09:00:00Z',
  last_used_at: '2027-02-01T10:00:00Z',
  ...overrides,
});
