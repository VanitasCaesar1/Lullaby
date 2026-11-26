// Stand-ins for the React Native modules and for the server. No sockets, no simulator: a route table answers
// `fetch`, and plain objects play expo-secure-store, react-native-passkeys and expo-crypto.
import type { SecureStoreLike } from '../../src/native';

export interface Call {
  method: string;
  path: string;
  headers: Headers;
  text: string;
  json: unknown;
  form: URLSearchParams;
}

export type Reply = Response | { status: number; body?: unknown; headers?: Record<string, string> } | Error;
export type Handler = (call: Call, n: number) => Reply | Promise<Reply>;

export function json(status: number, body?: unknown, headers: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: body === undefined ? headers : { 'content-type': 'application/json', ...headers },
  });
}

/** `routes` maps `"POST /refresh"` to a handler; an unmatched call answers 404 and is recorded. */
export function fakeServer(routes: Record<string, Handler | Reply>) {
  const calls: Call[] = [];
  const counts = new Map<string, number>();
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = input instanceof Request && init === undefined ? input : new Request(input, init);
    const url = new URL(request.url);
    const text = await request.clone().text();
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      parsed = undefined;
    }
    const call: Call = {
      method: request.method,
      path: url.pathname,
      headers: request.headers,
      text,
      json: parsed,
      form: new URLSearchParams(request.headers.get('content-type')?.includes('x-www-form-urlencoded') ? text : ''),
    };
    calls.push(call);
    const key = `${call.method} ${call.path}`;
    const n = (counts.get(key) ?? 0) + 1;
    counts.set(key, n);
    const route = routes[key];
    if (!route) return json(404, { error: `no route ${key}` });
    const reply = typeof route === 'function' ? await route(call, n) : route;
    if (reply instanceof Error) throw reply;
    if (reply instanceof Response) return reply;
    return json(reply.status, reply.body, reply.headers);
  };
  return {
    fetch,
    calls,
    count: (key: string) => calls.filter((c) => `${c.method} ${c.path}` === key).length,
    to: (key: string) => calls.filter((c) => `${c.method} ${c.path}` === key),
  };
}

export const tokenReply = (access: string, refresh: string, expiresIn = 900) =>
  json(200, { access_token: access, refresh_token: refresh, token_type: 'Bearer', expires_in: expiresIn, session_id: 'sid-1' });

/** An in-memory expo-secure-store that records every write, and can be slowed to open a read/write race. */
export function fakeSecureStore(initial: Record<string, string> = {}) {
  const data = new Map(Object.entries(initial));
  const log: { op: 'get' | 'set' | 'delete'; key: string; value?: string; options?: unknown }[] = [];
  let gate: Promise<void> | undefined;
  const store: SecureStoreLike & { data: Map<string, string>; log: typeof log; hold: (p: Promise<void>) => void } = {
    data,
    log,
    hold: (p) => {
      gate = p;
    },
    async getItemAsync(key, options) {
      log.push({ op: 'get', key, options });
      const value = data.get(key) ?? null;
      if (gate) await gate;
      return value;
    },
    async setItemAsync(key, value, options) {
      log.push({ op: 'set', key, value, options });
      data.set(key, value);
    },
    async deleteItemAsync(key, options) {
      log.push({ op: 'delete', key, options });
      data.delete(key);
    },
  };
  return store;
}

/** react-native-passkeys: `get`/`create` answer with a credential, null, or throw what the OS threw. */
export function fakePasskeys(
  behaviour: { supported?: boolean; get?: () => unknown; create?: () => unknown } = {},
) {
  const seen: { get: unknown[]; create: unknown[] } = { get: [], create: [] };
  return {
    seen,
    isSupported: () => behaviour.supported ?? true,
    async get(options: unknown) {
      seen.get.push(options);
      return (behaviour.get ?? (() => ({ id: 'cred-get', type: 'public-key' })))();
    },
    async create(options: unknown) {
      seen.create.push(options);
      return (behaviour.create ?? (() => ({ id: 'cred-new', type: 'public-key' })))();
    },
  };
}

export const osError = (name: string, message = name) => Object.assign(new Error(message), { name });

/** `real` answers, then the answer is lost on the way back: the server did the work, the phone saw a dropped connection. */
export const loseAnswer = (real: Handler, times = 1): Handler => async (call, n) => {
  const reply = await real(call, n);
  if (n <= times) throw new TypeError('Network request failed');
  return reply;
};

/**
 * Lullaby's `POST /token` refresh grant, written from the server's own rules (lullaby `handlers/token.rs`
 * `handle_refresh_token`, `TokenResponse`):
 * - the form must carry `client_id` (400 `invalid_request` "client_id is required" otherwise);
 * - an unknown token is 400 `invalid_grant`;
 * - a client whose `rotate_refresh_tokens` is off (`example-app` here) keeps its refresh token and the answer has
 *   **no `refresh_token` key** at all (`skip_serializing_if`); any other client rotates and gets one;
 * - the answer carries `session_id`, `refresh_absolute_expires_at` and `refresh_inactivity_expires_in`.
 */
export function fakeMobileTokenServer(options: { rotateFirstParty?: boolean } = {}) {
  const sessions = new Map<string, string>();
  const seen: { clientId: string | null; key: string | null; token: string | null; deviceId: string | null }[] = [];
  let serial = 0;
  const handler = (call: Call): Reply => {
    const clientId = call.form.get('client_id');
    const token = call.form.get('refresh_token');
    seen.push({ clientId, key: call.headers.get('idempotency-key'), token, deviceId: call.headers.get('x-device-id') });
    if (call.form.get('grant_type') !== 'refresh_token') return json(400, { error: 'unsupported_grant_type' });
    if (!clientId) return json(400, { error: 'invalid_request', error_description: 'client_id is required' });
    const sessionId = token ? sessions.get(token) : undefined;
    if (!sessionId) return json(400, { error: 'invalid_grant', error_description: 'Invalid refresh token' });
    serial += 1;
    const body: Record<string, unknown> = {
      access_token: `mobile-a${serial}`,
      token_type: 'Bearer',
      expires_in: 900,
      refresh_inactivity_expires_in: 2_592_000,
      refresh_absolute_expires_at: '2027-01-01T00:00:00Z',
      session_id: sessionId,
    };
    const firstParty = clientId === 'example-app';
    if (!firstParty || options.rotateFirstParty) {
      const next = `mobile-r${serial}`;
      sessions.delete(token ?? '');
      sessions.set(next, sessionId);
      body.refresh_token = next;
    }
    return json(200, body);
  };
  return {
    handler,
    seen,
    seed(refreshToken = 'mobile-r0', sessionId = 'mobile-s0'): string {
      sessions.set(refreshToken, sessionId);
      return refreshToken;
    },
    holds: (refreshToken: string) => sessions.has(refreshToken),
  };
}
