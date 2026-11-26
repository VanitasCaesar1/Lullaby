// A fake Treato ID behind a `fetch`, for the web adapter tests. The typed client sends a `Request`;
// `readCall` turns it into a plain record so a test says what the server received.

export interface Call {
  path: string;
  method: string;
  headers: Record<string, string>;
  /** JSON or form body, parsed; undefined for none. */
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

export interface Answer {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}

export type Answerer = (call: Call) => Answer | Promise<Answer>;

export async function readCall(input: RequestInfo | URL, init?: RequestInit): Promise<Call> {
  const request = input instanceof Request && init === undefined ? input : new Request(input, init);
  const text = await request.clone().text();
  const headers: Record<string, string> = {};
  request.headers.forEach((value, name) => {
    headers[name.toLowerCase()] = value;
  });
  let body: unknown;
  if (text) {
    if ((headers['content-type'] ?? '').includes('application/x-www-form-urlencoded')) {
      body = Object.fromEntries(new URLSearchParams(text));
    } else {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
  }
  const url = new URL(request.url);
  return { path: url.pathname + url.search, method: request.method, headers, body };
}

export const ID_URL = 'https://id.test';

/** `routes` maps "METHOD /path" (query excluded) to an answer; an unlisted route is a 404. */
export function fakeId(routes: Record<string, Answerer | Answer>) {
  const calls: Call[] = [];
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const call = await readCall(input, init);
    calls.push(call);
    const key = `${call.method} ${call.path.split('?')[0]}`;
    const route = routes[key];
    const answer = route === undefined ? { status: 404, body: { error: 'no route' } } : typeof route === 'function' ? await route(call) : route;
    const headers = new Headers(answer.headers);
    let payload: string | null = null;
    if (answer.body !== undefined) {
      payload = JSON.stringify(answer.body);
      headers.set('content-type', 'application/json');
    }
    return new Response(answer.status === 204 ? null : payload, { status: answer.status, headers });
  };
  return { fetch, calls, callsTo: (key: string) => calls.filter((c) => `${c.method} ${c.path.split('?')[0]}` === key) };
}

/** A JWT whose payload is `claims` (unsigned: the adapter only reads claims, never trusts them). */
export function jwt(claims: Record<string, unknown>): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'none' })}.${part(claims)}.sig`;
}

export const SECRET = 'a-test-secret-that-is-at-least-32-characters-long';
