// Runs the built package (../dist) under the jest-expo preset the apps' own tests use, to show
// that fetch, Request/Response, URLSearchParams and Zod behave in the React Native runtime the
// way the generated client assumes. No network: a function stands in for the server.
import {
  AuthApiError,
  createAuthClient,
  getProfile,
  identify,
  schemas,
} from '@treato-private-limited/auth-client';

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

test('the runtime has the web APIs the client needs', () => {
  expect(typeof fetch).toBe('function');
  expect(typeof Request).toBe('function');
  expect(typeof Response).toBe('function');
  expect(typeof Headers).toBe('function');
  expect(typeof URLSearchParams).toBe('function');
  expect(new Request('https://x.test/a', { method: 'POST', body: '{}' }).clone().method).toBe('POST');
});

test('Zod: a response parses, a malformed one is refused with a path', () => {
  const ok = schemas.zIdentifyResponse.parse({
    status: 'new_user',
    methods: ['otp'],
    otp_channels: ['sms'],
    default_channel: 'sms',
  });
  expect(ok.status).toBe('new_user');
  const bad = schemas.zIdentifyResponse.safeParse({ status: 'new_user', methods: 'otp' });
  expect(bad.success).toBe(false);
  expect(bad.success ? [] : bad.error.issues.map((i) => i.path[0])).toContain('methods');
});

test('a generated call sends its JSON body and returns the typed data', async () => {
  const seen: { url: string; method: string; body: string; client: string | null }[] = [];
  const auth = createAuthClient({
    baseUrl: 'https://auth.test',
    getTokens: () => null,
    setTokens: () => {},
    fetch: async (input, init) => {
      const request = input instanceof Request ? input : new Request(input, init);
      seen.push({
        url: request.url,
        method: request.method,
        body: await request.text(),
        client: request.headers.get('x-treato-client'),
      });
      return json(200, {
        status: 'existing_user',
        methods: ['otp', 'password'],
        otp_channels: ['sms'],
        default_channel: 'sms',
      });
    },
  });

  const { data } = await identify({
    client: auth.client,
    body: { identifier: '+919876500123' },
    throwOnError: true,
  });

  expect(schemas.zIdentifyResponse.parse(data).status).toBe('existing_user');
  expect(seen).toEqual([
    {
      url: 'https://auth.test/identify',
      method: 'POST',
      body: JSON.stringify({ identifier: '+919876500123' }),
      client: require('../package.json').version,
    },
  ]);
});

test('an error body becomes an AuthApiError, and Retry-After is read', async () => {
  const auth = createAuthClient({
    baseUrl: 'https://auth.test',
    getTokens: () => null,
    setTokens: () => {},
    fetch: async () => json(429, { error: { code: 'rate_limited', message: 'Slow down', retry_after_seconds: 30 } }, { 'retry-after': '30' }),
  });
  const error = await identify({ client: auth.client, body: { identifier: 'a' }, throwOnError: true }).catch((e) => e);
  expect(error).toBeInstanceOf(AuthApiError);
  expect(error.kind).toBe('health');
  expect(error.retryAfterSeconds).toBe(30);
});

test('token_stale: one refresh, one retry with the new token, in this runtime', async () => {
  let tokens = { accessToken: 'old', refreshToken: 'r1' };
  const calls: string[] = [];
  const auth = createAuthClient({
    baseUrl: 'https://auth.test',
    getTokens: () => tokens,
    setTokens: (t) => {
      tokens = t;
    },
    fetch: async (input, init) => {
      const request = input instanceof Request ? input : new Request(input, init);
      const path = new URL(request.url).pathname;
      calls.push(`${path} ${request.headers.get('authorization') ?? '-'}`);
      if (path === '/refresh') {
        return json(200, { access_token: 'fresh', refresh_token: 'r2', token_type: 'Bearer', expires_in: 900, session_id: 's' });
      }
      return request.headers.get('authorization') === 'Bearer fresh'
        ? json(200, { id: 'u1' })
        : json(401, { error: { code: 'token_stale', message: 'refresh' } });
    },
  });

  const { data } = await getProfile({ client: auth.client, throwOnError: true });

  expect(data).toEqual({ id: 'u1' });
  expect(calls).toEqual(['/profile Bearer old', '/refresh -', '/profile Bearer fresh']);
  expect(tokens).toEqual({ accessToken: 'fresh', refreshToken: 'r2' });
});
