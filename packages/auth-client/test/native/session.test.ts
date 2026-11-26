import { describe, expect, test, vi } from 'vitest';

import { AuthApiError, getProfile } from '../../src';
import {
  CLIENT_HEADER,
  SessionRefreshUnavailableError,
  createMemoryTokenStore,
  createNativeAuth,
} from '../../src/native';
import { createSecureTokenStore } from '../../src/native';
import { fakeHealthServer, fakeMobileTokenServer, fakeSecureStore, fakeServer, json, loseAnswer, tokenReply } from './fakes';

const BASE = 'https://auth.test';
const NOW = 1_000_000_000_000;

function setup(
  routes: Parameters<typeof fakeServer>[0],
  options: { tokens?: { accessToken: string; refreshToken: string; expiresAt?: number } | null; extra?: Record<string, unknown> } = {},
) {
  const server = fakeServer(routes);
  const store = createMemoryTokenStore(
    options.tokens === null ? undefined : (options.tokens ?? { accessToken: 'old', refreshToken: 'r1', expiresAt: NOW + 600_000 }),
  );
  const expired: AuthApiError[] = [];
  const auth = createNativeAuth({
    baseUrl: BASE,
    store,
    fetch: server.fetch,
    now: () => NOW,
    onSessionExpired: (e) => expired.push(e),
    ...(options.extra ?? {}),
  });
  return { server, store, auth, expired };
}

const profileOk = (call: { headers: Headers }) =>
  call.headers.get('authorization') === 'Bearer fresh' ? json(200, { id: 'u1' }) : undefined;

describe('single-flight refresh', () => {
  test('ten calls that find the access token near its end send one /refresh and all use the new token', async () => {
    const { server, auth, store } = setup(
      {
        'POST /refresh': async () => {
          await new Promise((r) => setTimeout(r, 20));
          return tokenReply('fresh', 'r2');
        },
      },
      { tokens: { accessToken: 'old', refreshToken: 'r1', expiresAt: NOW + 30_000 } }, // inside the 2-minute skew
    );
    const tokens = await Promise.all(Array.from({ length: 10 }, () => auth.getAccessToken()));
    expect(tokens).toEqual(Array(10).fill('fresh'));
    expect(server.count('POST /refresh')).toBe(1);
    expect(server.to('POST /refresh')[0]?.json).toEqual({ refresh_token: 'r1' });
    // the refresh token rotated: both halves are stored
    expect(await store.read()).toMatchObject({ accessToken: 'fresh', refreshToken: 'r2', sessionId: 'sid-1' });
    expect((await store.read())?.expiresAt).toBe(NOW + 900_000);
  });

  test('a token that is not near its end is used as is, with no refresh', async () => {
    const { server, auth } = setup({});
    expect(await auth.getAccessToken()).toBe('old');
    expect(server.calls).toHaveLength(0);
  });

  test('a cold start (refresh token only, no access token) refreshes before the first call', async () => {
    const { server, auth } = setup({ 'POST /refresh': () => tokenReply('fresh', 'r2') }, { tokens: { accessToken: '', refreshToken: 'r1' } });
    expect(await auth.getAccessToken()).toBe('fresh');
    expect(server.count('POST /refresh')).toBe(1);
  });

  test('signed out: no token and no request', async () => {
    const { server, auth } = setup({}, { tokens: null });
    expect(await auth.getAccessToken()).toBeNull();
    expect(server.calls).toHaveLength(0);
    await expect(auth.refresh()).rejects.toBeInstanceOf(AuthApiError);
  });

  test('the next refresh after one settles is a new request', async () => {
    let n = 0;
    const { server, auth } = setup({ 'POST /refresh': () => tokenReply(`a${++n}`, `r${n + 1}`) });
    await auth.refresh();
    await auth.refresh();
    expect(server.count('POST /refresh')).toBe(2);
    expect(server.to('POST /refresh')[1]?.json).toEqual({ refresh_token: 'r2' });
  });

  test('a refresh that outlives a sign-out does not write its tokens back', async () => {
    const { auth, store } = setup({
      'POST /refresh': async () => {
        await new Promise((r) => setTimeout(r, 20));
        return tokenReply('fresh', 'r2');
      },
    });
    const pending = auth.refresh().catch((e: unknown) => e);
    await store.clear();
    const outcome = await pending;
    expect(outcome).toBeInstanceOf(AuthApiError);
    expect(await store.read()).toBeNull();
  });
});

describe('refresh failures', () => {
  test.each([
    ['a 401 with a JSON body', { status: 401, body: { error: 'Invalid refresh token' } }],
    ['a 400 invalid_grant', { status: 400, body: { error: 'invalid_grant', error_description: 'spent' } }],
    ['a 403 account_suspended', { status: 403, body: { error: 'account_suspended' } }],
  ])('%s ends the session: tokens cleared, onSessionExpired called once', async (_name, reply) => {
    const { auth, store, expired } = setup({ 'POST /refresh': reply });
    await expect(auth.refresh()).rejects.toBeInstanceOf(AuthApiError);
    expect(await store.read()).toBeNull();
    expect(expired).toHaveLength(1);
  });

  test.each([
    ['an outage (503)', { status: 503, body: { error: 'down' } }],
    ['a rate limit (429)', { status: 429, headers: { 'retry-after': '7' } }],
    ['a proxy page (401, no JSON)', new Response('<html>portal</html>', { status: 401 })],
    ['an empty 401', { status: 401 }],
    ['a network failure', new TypeError('Network request failed')],
  ])('%s keeps the session and says the refresh is unavailable', async (_name, reply) => {
    const { auth, store, expired } = setup({ 'POST /refresh': reply });
    const error = await auth.refresh().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SessionRefreshUnavailableError);
    expect((error as SessionRefreshUnavailableError).retryable).toBe(true);
    expect(await store.read()).toMatchObject({ refreshToken: 'r1' });
    expect(expired).toHaveLength(0);
  });

  test('the 429 carries Retry-After', async () => {
    const { auth } = setup({ 'POST /refresh': { status: 429, headers: { 'retry-after': '7' } } });
    const error = (await auth.refresh().catch((e: unknown) => e)) as SessionRefreshUnavailableError;
    expect(error.retryAfterSeconds).toBe(7);
    expect(error.status).toBe(429);
  });

  test('a refresh that hangs is cut off and counts as unavailable', async () => {
    vi.useFakeTimers();
    try {
      const { auth, store } = setup({ 'POST /refresh': () => new Promise<never>(() => undefined) }, { extra: { refreshTimeoutMs: 1_000 } });
      const outcome = auth.refresh().catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(1_500);
      expect(await outcome).toBeInstanceOf(SessionRefreshUnavailableError);
      expect(await store.read()).toMatchObject({ refreshToken: 'r1' });
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('a token refusal refreshes once and replays; anything else is an answer', () => {
  const refusals: [string, () => Response][] = [
    ['an empty 401', () => new Response(null, { status: 401 })],
    ['{"error":"Unauthorized"}', () => json(401, { error: 'Unauthorized' })],
    ['token_stale (gateway envelope)', () => json(401, { error: { code: 'token_stale', message: 'Refresh' } })],
    ['token_stale (coded body)', () => json(401, { error: 'token_stale', message: 'Refresh' })],
  ];

  test.each(refusals)('%s: one refresh, one replay with the new token', async (_name, refusal) => {
    const { server, auth } = setup({
      'POST /refresh': () => tokenReply('fresh', 'r2'),
      'GET /profile': (call) => profileOk(call) ?? refusal(),
    });
    const { data } = await getProfile({ client: auth.client, throwOnError: true });
    expect(data).toEqual({ id: 'u1' });
    expect(server.count('POST /refresh')).toBe(1);
    const sent = server.to('GET /profile').map((c) => c.headers.get('authorization'));
    expect(sent).toEqual(['Bearer old', 'Bearer fresh']);
  });

  test.each([
    ['a coded body', () => json(401, { error: 'invalid_code', message: 'Wrong code' })],
    ['a plain message', () => json(401, { error: 'Invalid credentials' })],
    ['the filler with extra fields', () => json(401, { error: 'Unauthorized', detail: 'x' })],
    ['a 403', () => json(403, { error: 'Unauthorized' })],
  ])('%s: no refresh, the error comes back typed', async (_name, answer) => {
    const { server, auth } = setup({ 'POST /refresh': () => tokenReply('fresh', 'r2'), 'GET /profile': () => answer() });
    const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AuthApiError);
    expect(server.count('POST /refresh')).toBe(0);
    expect(server.count('GET /profile')).toBe(1);
  });

  test('the replay is the last word: a second refusal comes back and does not loop', async () => {
    const { server, auth } = setup({
      'POST /refresh': () => tokenReply('fresh', 'r2'),
      'GET /profile': () => json(401, { error: 'Unauthorized' }),
    });
    const error = (await getProfile({ client: auth.client, throwOnError: true }).catch((e: unknown) => e)) as AuthApiError;
    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.isTokenRefusal).toBe(true);
    expect(server.count('GET /profile')).toBe(2);
    expect(server.count('POST /refresh')).toBe(1);
  });

  test('ten refused requests at once share one refresh', async () => {
    const { server, auth } = setup({
      'POST /refresh': async () => {
        await new Promise((r) => setTimeout(r, 20));
        return tokenReply('fresh', 'r2');
      },
      'GET /profile': (call) => profileOk(call) ?? json(401, { error: 'Unauthorized' }),
    });
    const results = await Promise.all(Array.from({ length: 10 }, () => getProfile({ client: auth.client, throwOnError: true })));
    expect(results).toHaveLength(10);
    expect(server.count('POST /refresh')).toBe(1);
  });

  test('a request refused after another already refreshed is replayed with the stored token, with no second refresh', async () => {
    const { server, auth, store } = setup({
      'POST /refresh': () => tokenReply('fresh', 'r2'),
      'GET /profile': async (call) => {
        if (call.headers.get('authorization') === 'Bearer fresh') return json(200, { id: 'u1' });
        // the first call to be refused finds the session refreshed already by a faster one
        await store.write({ accessToken: 'fresh', refreshToken: 'r2' });
        return json(401, { error: 'Unauthorized' });
      },
    });
    await getProfile({ client: auth.client, throwOnError: true });
    expect(server.count('POST /refresh')).toBe(0);
  });

  test('a refused refresh after a refusal ends the session and the caller gets the refresh error', async () => {
    const { auth, store, expired } = setup({
      'POST /refresh': { status: 401, body: { error: 'Invalid refresh token' } },
      'GET /profile': () => json(401, { error: 'Unauthorized' }),
    });
    await expect(getProfile({ client: auth.client, throwOnError: true })).rejects.toBeInstanceOf(AuthApiError);
    expect(await store.read()).toBeNull();
    expect(expired).toHaveLength(1);
  });

  test('authFetch, for the app\'s own backend, does the same: bearer, refusal, one refresh, one replay', async () => {
    const { server, auth } = setup({
      'POST /refresh': () => tokenReply('fresh', 'r2'),
      'GET /api/patients': (call) => (call.headers.get('authorization') === 'Bearer fresh' ? json(200, [1]) : json(401, { error: 'Unauthorized' })),
    });
    const response = await auth.authFetch('https://api.test/api/patients');
    expect(await response.json()).toEqual([1]);
    expect(server.to('GET /api/patients').map((c) => c.headers.get('authorization'))).toEqual(['Bearer old', 'Bearer fresh']);
    expect(server.count('POST /refresh')).toBe(1);
  });

  test('authFetch replays a POST body', async () => {
    const { server, auth } = setup({
      'POST /refresh': () => tokenReply('fresh', 'r2'),
      'POST /api/rx': (call) => (call.headers.get('authorization') === 'Bearer fresh' ? json(201, { ok: true }) : json(401, { error: 'Unauthorized' })),
    });
    const response = await auth.authFetch('https://api.test/api/rx', { method: 'POST', body: JSON.stringify({ a: 1 }), headers: { 'content-type': 'application/json' } });
    expect(response.status).toBe(201);
    expect(server.to('POST /api/rx').map((c) => c.text)).toEqual(['{"a":1}', '{"a":1}']);
  });
});

describe('headers', () => {
  test('X-Lullaby-Client and the app\'s device headers go on every request; clientHeader: false drops the first only', async () => {
    const { server, auth } = setup({ 'GET /profile': () => json(200, { id: 'u1' }) }, { extra: { headers: async () => ({ 'X-Device-ID': 'dev-1' }) } });
    await getProfile({ client: auth.client, throwOnError: true });
    const call = server.to('GET /profile')[0];
    expect(call?.headers.get(CLIENT_HEADER)).toMatch(/^\d+\.\d+\.\d+$/);
    expect(call?.headers.get('x-device-id')).toBe('dev-1');

    const off = setup({ 'GET /profile': () => json(200, { id: 'u1' }) }, { extra: { clientHeader: false, headers: () => ({ 'X-Device-ID': 'dev-1' }) } });
    await getProfile({ client: off.auth.client, throwOnError: true });
    const plain = off.server.to('GET /profile')[0];
    expect(plain?.headers.has(CLIENT_HEADER)).toBe(false);
    expect(plain?.headers.get('x-device-id')).toBe('dev-1');
  });

  test('the refresh call carries them too', async () => {
    const { server, auth } = setup({ 'POST /refresh': () => tokenReply('fresh', 'r2') }, { extra: { headers: () => ({ 'X-Device-ID': 'dev-1' }) } });
    await auth.refresh();
    expect(server.to('POST /refresh')[0]?.headers.get('x-device-id')).toBe('dev-1');
    expect(server.to('POST /refresh')[0]?.headers.get(CLIENT_HEADER)).toBeTruthy();
  });
});

describe('sign-out', () => {
  test('clears the tokens and revokes the refresh token with token_type_hint refresh_token', async () => {
    const { server, auth, store } = setup({ 'POST /token/revoke': { status: 200, body: {} } });
    const outcome = await auth.signOut();
    expect(outcome).toEqual({ revoked: true });
    expect(await store.read()).toBeNull();
    const call = server.to('POST /token/revoke')[0];
    expect(call?.form.get('token')).toBe('r1'); // the refresh token, never the access token
    expect(call?.form.get('token_type_hint')).toBe('refresh_token');
  });

  test('the public-client endpoint adds client_id', async () => {
    const { server, auth } = setup({ 'POST /oauth/revoke': { status: 200, body: {} } }, { extra: { revokeEndpoint: 'oauth', clientId: 'example-health' } });
    await auth.signOut();
    const form = server.to('POST /oauth/revoke')[0]?.form;
    expect(form?.get('client_id')).toBe('example-health');
    expect(form?.get('token_type_hint')).toBe('refresh_token');
  });

  test('a failed revoke never keeps the person signed in', async () => {
    const { auth, store } = setup({ 'POST /token/revoke': new TypeError('offline') });
    expect(await auth.signOut()).toEqual({ revoked: false });
    expect(await store.read()).toBeNull();
  });

  test('a revoke that hangs is cut off', async () => {
    vi.useFakeTimers();
    try {
      const { auth, store } = setup({ 'POST /token/revoke': () => new Promise<never>(() => undefined) }, { extra: { revokeTimeoutMs: 500 } });
      const out = auth.signOut();
      await vi.advanceTimersByTimeAsync(800);
      expect(await out).toEqual({ revoked: false });
      expect(await store.read()).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  test('signOut({ revoke: false }) only clears', async () => {
    const { server, auth } = setup({});
    expect(await auth.signOut({ revoke: false })).toEqual({ revoked: false });
    expect(server.calls).toHaveLength(0);
  });

  test('waits for a refresh in flight and revokes the rotated token, not the spent one', async () => {
    const { server, auth } = setup({
      'POST /refresh': async () => {
        await new Promise((r) => setTimeout(r, 20));
        return tokenReply('fresh', 'r2');
      },
      'POST /token/revoke': { status: 200, body: {} },
    });
    const refreshing = auth.refresh();
    await auth.signOut();
    await refreshing.catch(() => undefined);
    expect(server.to('POST /token/revoke')[0]?.form.get('token')).toBe('r2');
  });

  test('signed out already: nothing to revoke', async () => {
    const { server, auth } = setup({}, { tokens: null });
    expect(await auth.signOut()).toEqual({ revoked: false });
    expect(server.calls).toHaveLength(0);
  });
});

describe('acceptTokens', () => {
  test('stores a sign-in answer with its lifetime and session id', async () => {
    const { auth, store } = setup({}, { tokens: null });
    const stored = await auth.acceptTokens({ access_token: 'a', refresh_token: 'r', expires_in: 900, session_id: 's' }, { userId: 'u9' });
    expect(stored).toMatchObject({ accessToken: 'a', refreshToken: 'r', expiresAt: NOW + 900_000, sessionId: 's', userId: 'u9' });
    expect(await store.read()).toEqual(stored);
  });

  test('refuses an answer without both tokens and stores nothing', async () => {
    const { auth, store } = setup({}, { tokens: null });
    await expect(auth.acceptTokens({ access_token: 'a' })).rejects.toThrow(/incomplete/i);
    expect(await store.read()).toBeNull();
  });
});

describe('what ends a session: only the refusals Lullaby sends', () => {
  test.each([
    ['invalid_grant, bare (the /oauth/token refusal)', 400, { error: 'invalid_grant' }],
    ['invalid_grant, bare, as a 401', 401, { error: 'invalid_grant' }],
    ['Invalid refresh token (/refresh)', 401, { error: 'Invalid refresh token' }],
    ['Session has been revoked (/refresh)', 401, { error: 'Session has been revoked' }],
    ['Session expired (/refresh)', 401, { error: 'Session expired' }],
    ['User not found (/refresh)', 401, { error: 'User not found' }],
    ['Account is unavailable (/refresh)', 401, { error: 'Account is unavailable' }],
    ['account_suspended (/refresh)', 403, { error: 'account_suspended' }],
    ['a coded session_expired', 400, { error: 'session_expired', message: 'Session expired' }],
    ['a coded session_revoked', 401, { error: 'session_revoked', message: 'Device signed out' }],
    ['a health-shaped session_ended', 401, { error: { code: 'session_ended', message: 'ended' } }],
  ])('%s ends the session', async (_name, status, body) => {
    const { auth, store, expired } = setup({ 'POST /refresh': { status, body } });
    await expect(auth.refresh()).rejects.toBeInstanceOf(AuthApiError);
    expect(await store.read()).toBeNull();
    expect(expired).toHaveLength(1);
  });

  test.each([
    ['a bare {"error":"Forbidden"} from a middleware layer', 403, { error: 'Forbidden' }],
    ['a bare {"error":"Unauthorized"}', 401, { error: 'Unauthorized' }],
    ['an invalid_request (a client bug, not a verdict on the session)', 400, { error: 'invalid_request', error_description: 'bad form' }],
    ['a 400 with an unknown plain message', 400, { error: 'Bad request' }],
    ['a 403 with a WAF-style JSON body', 403, { message: 'blocked' }],
  ])('%s keeps the session', async (_name, status, body) => {
    const { auth, store, expired } = setup({ 'POST /refresh': { status, body } });
    const error = await auth.refresh().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SessionRefreshUnavailableError);
    expect(await store.read()).toMatchObject({ refreshToken: 'r1' });
    expect(expired).toHaveLength(0);
  });
});

describe("example-health's refresh: /oauth/token with an Idempotency-Key (refreshEndpoint: 'oauth')", () => {
  const healthSetup = (overrides: { handler?: (h: ReturnType<typeof fakeHealthServer>) => Parameters<typeof fakeServer>[0][string]; now?: () => number } = {}) => {
    const health = fakeHealthServer(overrides.now ? { now: overrides.now } : {});
    const refreshToken = health.seed();
    const server = fakeServer({ 'POST /oauth/token': overrides.handler ? overrides.handler(health) : health.handler });
    const secure = fakeSecureStore();
    const mkAuth = (data = secure) =>
      createNativeAuth({
        baseUrl: BASE,
        clientId: 'example-health',
        refreshEndpoint: 'oauth',
        revokeEndpoint: 'oauth',
        store: createSecureTokenStore({ secureStore: data, persistAccessToken: false }),
        fetch: server.fetch,
        ...(overrides.now ? { now: overrides.now } : { now: () => NOW }),
      });
    return { health, server, secure, mkAuth, refreshToken };
  };
  const signedIn = async (auth: ReturnType<typeof createNativeAuth>, refreshToken: string) => {
    await auth.store.write({ accessToken: '', refreshToken });
  };

  test('posts the form grant to /oauth/token with client_id and a valid Idempotency-Key, never to /refresh', async () => {
    const { health, server, mkAuth, refreshToken } = healthSetup();
    const auth = mkAuth();
    await signedIn(auth, refreshToken);
    const tokens = await auth.refresh();
    expect(server.count('POST /refresh')).toBe(0);
    const call = server.to('POST /oauth/token')[0];
    expect(Object.fromEntries(call?.form ?? [])).toEqual({ grant_type: 'refresh_token', client_id: 'example-health', refresh_token: 'health-r0' });
    expect(call?.headers.get('content-type')).toContain('application/x-www-form-urlencoded');
    expect(call?.headers.get('idempotency-key')?.length).toBeGreaterThanOrEqual(22);
    expect(health.seen).toHaveLength(1);
    // the rotated pair, and what Health's record needs: the absolute end of the session and the family
    expect(tokens).toMatchObject({
      accessToken: 'health-a1',
      refreshToken: 'health-r1',
      sessionId: 'health-s0',
      refreshFamilyId: 'health-f0',
      refreshAbsoluteExpiresAt: '2027-01-01T00:00:00Z',
    });
    expect(tokens.expiresAt).toBe(NOW + 900_000);
    expect(await auth.store.read()).toMatchObject({ refreshToken: 'health-r1', refreshFamilyId: 'health-f0' });
  });

  test('a refresh needs the app to say which client it is', () => {
    expect(() => createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore(), refreshEndpoint: 'oauth' })).toThrow(/clientId/);
  });

  test('the attempt id is written before the request and a lost answer is retried once with the same token and key', async () => {
    const { health, server, secure, mkAuth, refreshToken } = healthSetup({ handler: (h) => loseAnswer(h.handler, 1) });
    const auth = mkAuth();
    await signedIn(auth, refreshToken);
    const tokens = await auth.refresh();
    const [first, second] = server.to('POST /oauth/token');
    expect(server.to('POST /oauth/token')).toHaveLength(2);
    expect(first?.headers.get('idempotency-key')).toBe(second?.headers.get('idempotency-key'));
    expect(first?.form.get('refresh_token')).toBe('health-r0');
    expect(second?.form.get('refresh_token')).toBe('health-r0');
    // the server rotated once and gave the same successor back
    expect(tokens.refreshToken).toBe(health.successorOf('health-r0')?.refresh_token);
    expect(health.familyRevoked('health-f0')).toBe(false);
    // success starts the next attempt with a key of its own, already stored
    const stored = JSON.parse(secure.data.get('lullaby_tokens') ?? '{}') as { pendingRefreshAttemptId?: string };
    expect(stored.pendingRefreshAttemptId).toBeTruthy();
    expect(stored.pendingRefreshAttemptId).not.toBe(first?.headers.get('idempotency-key'));
  });

  test('two lost answers: the session is kept and the next refresh, even after a restart, uses the same key and recovers', async () => {
    const { health, server, secure, mkAuth, refreshToken } = healthSetup({ handler: (h) => loseAnswer(h.handler, 2) });
    const auth = mkAuth();
    await signedIn(auth, refreshToken);
    const failed = await auth.refresh().catch((e: unknown) => e);
    expect(failed).toBeInstanceOf(SessionRefreshUnavailableError);
    expect(server.to('POST /oauth/token')).toHaveLength(2); // one retry, not a loop
    expect(JSON.parse(secure.data.get('lullaby_tokens') ?? '{}')).toMatchObject({ refreshToken: 'health-r0' });

    const restarted = mkAuth(secure); // a new process over the same keychain
    const tokens = await restarted.refresh();
    const keys = new Set(server.to('POST /oauth/token').map((c) => c.headers.get('idempotency-key')));
    expect(keys.size).toBe(1); // one attempt, one key, however many tries
    expect(tokens.refreshToken).toBe(health.successorOf('health-r0')?.refresh_token);
    expect(health.familyRevoked('health-f0')).toBe(false);
  });

  test('every successful refresh uses a new key; a refresh with a spent token and another key ends the session (family revoked)', async () => {
    const { health, server, mkAuth, refreshToken } = healthSetup();
    const auth = mkAuth();
    await signedIn(auth, refreshToken);
    await auth.refresh();
    await auth.refresh();
    const keys = server.to('POST /oauth/token').map((c) => c.headers.get('idempotency-key'));
    expect(new Set(keys).size).toBe(2);
    // the server's answer to a replay of the first token under a fresh key: invalid_grant, family gone
    await auth.store.write({ accessToken: '', refreshToken: 'health-r0' });
    const expired: unknown[] = [];
    const again = createNativeAuth({ ...auth.options, onSessionExpired: (e) => expired.push(e) });
    await expect(again.refresh()).rejects.toBeInstanceOf(AuthApiError);
    expect(health.familyRevoked('health-f0')).toBe(true);
    expect(expired).toHaveLength(1);
    expect(await auth.store.read()).toBeNull();
  });

  test('a refused key (400 invalid_request) is not a verdict on the session', async () => {
    const { mkAuth, refreshToken } = healthSetup({ handler: () => () => json(400, { error: 'invalid_request', error_description: 'Idempotency-Key is required' }) });
    const auth = mkAuth();
    await signedIn(auth, refreshToken);
    await expect(auth.refresh()).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    expect(await auth.store.read()).toMatchObject({ refreshToken: 'health-r0' });
  });

  test("revokeEndpoint 'oauth' needs a clientId too", () => {
    expect(() => createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore(), revokeEndpoint: 'oauth' })).toThrow(/clientId/);
  });
});

describe("example-mobile-legacy's refresh: POST /token as today (refreshEndpoint: 'token', example-mobile does not rotate)", () => {
  const mobileSetup = (options: { rotateFirstParty?: boolean; extra?: Record<string, unknown> } = {}) => {
    const mobile = fakeMobileTokenServer(options.rotateFirstParty ? { rotateFirstParty: true } : {});
    const refreshToken = mobile.seed();
    const server = fakeServer({ 'POST /token': mobile.handler });
    const store = createMemoryTokenStore({ accessToken: 'old', refreshToken, expiresAt: NOW - 1 });
    const auth = createNativeAuth({
      baseUrl: BASE,
      clientId: 'example-mobile',
      refreshEndpoint: 'token',
      store,
      fetch: server.fetch,
      now: () => NOW,
      headers: () => ({ 'X-Device-ID': 'dev-1' }),
      ...(options.extra ?? {}),
    });
    return { mobile, server, store, auth, refreshToken };
  };

  test('posts the form to /token with client_id=example-mobile, the device header, and no Idempotency-Key', async () => {
    const { server, auth, mobile } = mobileSetup();
    await auth.refresh();
    expect(server.count('POST /refresh')).toBe(0);
    expect(server.count('POST /oauth/token')).toBe(0);
    const call = server.to('POST /token')[0];
    expect(Object.fromEntries(call?.form ?? [])).toEqual({ grant_type: 'refresh_token', client_id: 'example-mobile', refresh_token: 'mobile-r0' });
    expect(call?.headers.get('content-type')).toContain('application/x-www-form-urlencoded');
    expect(call?.headers.has('idempotency-key')).toBe(false);
    expect(call?.headers.get('x-device-id')).toBe('dev-1');
    expect(mobile.seen).toHaveLength(1);
  });

  test('a non-rotating answer (no refresh_token key) keeps the old refresh token, and the session keeps renewing', async () => {
    const { server, auth, store, mobile } = mobileSetup();
    const first = await auth.refresh();
    expect(first).toMatchObject({ accessToken: 'mobile-a1', refreshToken: 'mobile-r0', sessionId: 'mobile-s0' });
    expect(first.expiresAt).toBe(NOW + 900_000);
    await store.write({ ...first, expiresAt: NOW - 1 });
    const second = await auth.refresh(); // still the original token: the server kept it
    expect(second).toMatchObject({ accessToken: 'mobile-a2', refreshToken: 'mobile-r0' });
    expect(server.to('POST /token').map((c) => c.form.get('refresh_token'))).toEqual(['mobile-r0', 'mobile-r0']);
    expect(mobile.holds('mobile-r0')).toBe(true);
    expect(await store.read()).toMatchObject({ refreshToken: 'mobile-r0' });
  });

  test('an answer that does carry a refresh token stores it', async () => {
    const { auth, store, mobile } = mobileSetup({ rotateFirstParty: true });
    const tokens = await auth.refresh();
    expect(tokens.refreshToken).toBe('mobile-r1');
    expect(await store.read()).toMatchObject({ refreshToken: 'mobile-r1' });
    expect(mobile.holds('mobile-r0')).toBe(false);
    await store.write({ ...tokens, expiresAt: NOW - 1 });
    expect((await auth.refresh()).refreshToken).toBe('mobile-r2');
  });

  test('an invalid_grant (400, as the server sends it) ends the session', async () => {
    const { auth, store, mobile } = mobileSetup();
    await store.write({ accessToken: 'old', refreshToken: 'unknown', expiresAt: NOW - 1 });
    await expect(auth.refresh()).rejects.toBeInstanceOf(AuthApiError);
    expect(await store.read()).toBeNull();
    expect(mobile.seen).toHaveLength(1);
  });

  test('a refresh needs the app to say which client it is (the server decides rotation from client_id)', () => {
    expect(() => createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore(), refreshEndpoint: 'token' })).toThrow(/clientId/);
  });

  test("the default endpoint ('refresh') still posts the JSON body and sends no Idempotency-Key", async () => {
    const { server, auth } = setup({ 'POST /refresh': () => tokenReply('fresh', 'r2') });
    await auth.refresh();
    expect(server.count('POST /oauth/token')).toBe(0);
    expect(server.to('POST /refresh')[0]?.headers.has('idempotency-key')).toBe(false);
  });
});

describe('authFetch: the app\'s own backend refuses with its own 401s', () => {
  const API = 'https://api.test';
  const refreshRoutes = { 'POST /refresh': () => tokenReply('fresh', 'r2') };

  test("backendgo's coded 401 (invalid_credentials) is a token refusal: one refresh, one replay", async () => {
    const { server, auth } = setup({
      ...refreshRoutes,
      'GET /api/patients': (call) =>
        call.headers.get('authorization') === 'Bearer fresh' ? json(200, [1]) : json(401, { error: 'invalid_credentials', message: 'Invalid credentials' }),
    });
    const response = await auth.authFetch(`${API}/api/patients`);
    expect(response.status).toBe(200);
    expect(server.count('POST /refresh')).toBe(1);
    expect(server.count('GET /api/patients')).toBe(2);
  });

  test('any 401 from another origin refreshes, whatever its body (an empty one, a plain one)', async () => {
    for (const refusal of [json(401), json(401, { error: 'token expired' }), new Response('nope', { status: 401 })]) {
      const { server, auth } = setup({
        ...refreshRoutes,
        'GET /api/me': (call) => (call.headers.get('authorization') === 'Bearer fresh' ? json(200, {}) : refusal.clone()),
      });
      expect((await auth.authFetch(`${API}/api/me`)).status).toBe(200);
      expect(server.count('POST /refresh')).toBe(1);
    }
  });

  test('a replay that is refused again is the answer: no second refresh, no loop', async () => {
    const { server, auth } = setup({ ...refreshRoutes, 'GET /api/me': () => json(401, { error: 'invalid_credentials' }) });
    expect((await auth.authFetch(`${API}/api/me`)).status).toBe(401);
    expect(server.count('POST /refresh')).toBe(1);
    expect(server.count('GET /api/me')).toBe(2);
  });

  test("Lullaby's own origin keeps the strict rule: a coded 401 there is an answer", async () => {
    const { server, auth } = setup({
      ...refreshRoutes,
      'POST /login': () => json(401, { error: 'invalid_credentials', message: 'Invalid credentials' }),
    });
    const response = await auth.authFetch(`${BASE}/login`, { method: 'POST', body: '{}' });
    expect(response.status).toBe(401);
    expect(server.count('POST /refresh')).toBe(0);
  });

  test('isRefusal replaces the rule for the app\'s backend', async () => {
    const seen: number[] = [];
    const { server, auth } = setup(
      { ...refreshRoutes, 'GET /api/me': () => json(401, { error: 'wrong_pin' }) },
      { extra: { isRefusal: async (response: Response) => { seen.push(response.status); return (await response.json()).error !== 'wrong_pin'; } } },
    );
    expect((await auth.authFetch(`${API}/api/me`)).status).toBe(401);
    expect(seen).toEqual([401]);
    expect(server.count('POST /refresh')).toBe(0);
  });

  test('a request without a bearer is never replayed', async () => {
    const { server, auth } = setup({ ...refreshRoutes, 'GET /api/me': () => json(401, { error: 'invalid_credentials' }) }, { tokens: null });
    expect((await auth.authFetch(`${API}/api/me`)).status).toBe(401);
    expect(server.count('POST /refresh')).toBe(0);
    expect(server.count('GET /api/me')).toBe(1);
  });

  test('rejects, rather than answering, when the refresh it needed is refused (session ended) or cannot be told', async () => {
    const refused = setup({ 'POST /refresh': { status: 401, body: { error: 'Invalid refresh token' } }, 'GET /api/me': () => json(401, {}) });
    await expect(refused.auth.authFetch(`${API}/api/me`)).rejects.toBeInstanceOf(AuthApiError);
    expect(refused.expired).toHaveLength(1);
    expect(await refused.store.read()).toBeNull();

    const down = setup({ 'POST /refresh': { status: 503 }, 'GET /api/me': () => json(401, {}) });
    await expect(down.auth.authFetch(`${API}/api/me`)).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    expect(await down.store.read()).toMatchObject({ refreshToken: 'r1' });

    const offline = setup({ 'GET /api/me': new TypeError('Network request failed') });
    await expect(offline.auth.authFetch(`${API}/api/me`)).rejects.toBeInstanceOf(TypeError);
  });
});

describe('an outage close to the access token\'s end', () => {
  const near = { accessToken: 'old', refreshToken: 'r1', expiresAt: NOW + 60_000 }; // valid, but inside the 2-minute skew

  test('uses the access token that is still valid, keeps the session, and does not hammer the server', async () => {
    let clock = NOW;
    const { server, auth, store } = setup({ 'POST /refresh': { status: 503, body: { error: 'down' } } }, { tokens: near, extra: { now: () => clock } });
    expect(await auth.getAccessToken()).toBe('old');
    expect(await auth.getAccessToken()).toBe('old');
    expect(await auth.getAccessToken()).toBe('old');
    expect(server.count('POST /refresh')).toBe(1); // the cooldown
    expect(await store.read()).toMatchObject({ refreshToken: 'r1' });
    clock = NOW + 31_000; // the default cooldown (30 s) has passed, 29 s of the token are left
    await auth.getAccessToken();
    expect(server.count('POST /refresh')).toBe(2);
  });

  test('the cooldown honours Retry-After', async () => {
    let clock = NOW;
    const { server, auth } = setup(
      { 'POST /refresh': { status: 429, headers: { 'retry-after': '90' } } },
      { tokens: { ...near, expiresAt: NOW + 110_000 }, extra: { now: () => clock } },
    );
    await auth.getAccessToken();
    clock = NOW + 60_000;
    expect(await auth.getAccessToken()).toBe('old');
    expect(server.count('POST /refresh')).toBe(1);
    clock = NOW + 91_000;
    await auth.getAccessToken();
    expect(server.count('POST /refresh')).toBe(2);
  });

  test('a good refresh after the outage ends the cooldown', async () => {
    let clock = NOW;
    let up = false;
    const { server, auth } = setup(
      { 'POST /refresh': () => (up ? tokenReply('fresh', 'r2') : { status: 503 }) },
      { tokens: near, extra: { now: () => clock } },
    );
    await auth.getAccessToken();
    up = true;
    await auth.refresh(); // an explicit refresh always tries
    expect(server.count('POST /refresh')).toBe(2);
    expect(await auth.getAccessToken()).toBe('fresh');
  });

  test('a token that has already ended is not offered: the outage rejects', async () => {
    const { auth, store } = setup({ 'POST /refresh': { status: 503 } }, { tokens: { accessToken: 'old', refreshToken: 'r1', expiresAt: NOW - 1 } });
    await expect(auth.getAccessToken()).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    expect(await store.read()).toMatchObject({ refreshToken: 'r1' });
  });

  test('a cold start (no access token) during an outage rejects', async () => {
    const { auth } = setup({ 'POST /refresh': { status: 503 } }, { tokens: { accessToken: '', refreshToken: 'r1' } });
    await expect(auth.getAccessToken()).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
  });

  test('authFetch goes ahead with the valid token', async () => {
    const { server, auth } = setup({ 'POST /refresh': { status: 503 }, 'GET /api/me': () => json(200, {}) }, { tokens: near });
    expect((await auth.authFetch('https://api.test/api/me')).status).toBe(200);
    expect(server.to('GET /api/me')[0]?.headers.get('authorization')).toBe('Bearer old');
  });
});

describe('a refresh never writes over a newer sign-in', () => {
  test('a sign-in that lands while the success key is being made is not overwritten by the refresh answer', async () => {
    let signedInDuringKey = false;
    const health = fakeHealthServer();
    const healthRefresh = health.seed();
    const healthServer = fakeServer({ 'POST /oauth/token': health.handler });
    let auth!: ReturnType<typeof createNativeAuth>;
    const healthStore = createMemoryTokenStore({ accessToken: '', refreshToken: healthRefresh, pendingRefreshAttemptId: 'k'.repeat(36) });
    auth = createNativeAuth({
      baseUrl: BASE,
      clientId: 'example-health',
      refreshEndpoint: 'oauth',
      store: healthStore,
      fetch: healthServer.fetch,
      now: () => NOW,
      // called once, after the answer: the key of the next attempt. A new sign-in lands meanwhile.
      randomId: async () => {
        await auth.acceptTokens({ access_token: 'new-a', refresh_token: 'new-r', expires_in: 900 });
        signedInDuringKey = true;
        return 'n'.repeat(36);
      },
    });
    const result = await auth.refresh();
    expect(signedInDuringKey).toBe(true);
    expect(result.refreshToken).toBe('new-r');
    expect(await healthStore.read()).toMatchObject({ accessToken: 'new-a', refreshToken: 'new-r' });
  });

  test('a sign-in that lands while the attempt key is being made: nothing is written over it and no request goes out with the old token', async () => {
    const health = fakeHealthServer();
    const healthRefresh = health.seed();
    const server = fakeServer({ 'POST /oauth/token': health.handler });
    const store = createMemoryTokenStore({ accessToken: '', refreshToken: healthRefresh });
    const auth: ReturnType<typeof createNativeAuth> = createNativeAuth({
      baseUrl: BASE,
      clientId: 'example-health',
      refreshEndpoint: 'oauth',
      store,
      fetch: server.fetch,
      now: () => NOW,
      randomId: async () => {
        await auth.acceptTokens({ access_token: 'new-a', refresh_token: 'new-r', expires_in: 900 });
        return 'n'.repeat(36);
      },
    });
    const result = await auth.refresh();
    expect(result.refreshToken).toBe('new-r');
    expect(await store.read()).toMatchObject({ accessToken: 'new-a', refreshToken: 'new-r' });
    expect((await store.read())?.pendingRefreshAttemptId).toBeUndefined();
    expect(server.count('POST /oauth/token')).toBe(0);
  });
});

describe("a lost rotating answer: the cooldown stays inside the server's recovery window", () => {
  const near = { accessToken: 'old', refreshToken: 'health-r0', expiresAt: NOW + 115_000, pendingRefreshAttemptId: 'k'.repeat(36) };
  const mk = (retryAfter: string | undefined, clock: () => number) => {
    const server = fakeServer({ 'POST /oauth/token': { status: 429, ...(retryAfter ? { headers: { 'retry-after': retryAfter } } : {}) } });
    const store = createMemoryTokenStore(near);
    const auth = createNativeAuth({ baseUrl: BASE, clientId: 'example-health', refreshEndpoint: 'oauth', store, fetch: server.fetch, now: clock });
    return { server, auth };
  };

  test('Retry-After: 600 on a rotating refresh waits 60 s, not 10 minutes (the key is only good for 120 s)', async () => {
    let clock = NOW;
    const { server, auth } = mk('600', () => clock);
    await auth.getAccessToken();
    clock = NOW + 30_000;
    await auth.getAccessToken();
    expect(server.count('POST /oauth/token')).toBe(1);
    clock = NOW + 61_000;
    await auth.getAccessToken();
    expect(server.count('POST /oauth/token')).toBe(2);
  });

  test('refreshCooldownMs is capped the same way', async () => {
    let clock = NOW;
    const server = fakeServer({ 'POST /oauth/token': { status: 503 } });
    const auth = createNativeAuth({ baseUrl: BASE, clientId: 'example-health', refreshEndpoint: 'oauth', store: createMemoryTokenStore(near), fetch: server.fetch, now: () => clock, refreshCooldownMs: 300_000 });
    await auth.getAccessToken();
    clock = NOW + 61_000;
    await auth.getAccessToken();
    expect(server.count('POST /oauth/token')).toBe(2);
  });

  test('a non-rotating refresh keeps honouring a long Retry-After', async () => {
    let clock = NOW;
    const server = fakeServer({ 'POST /token': { status: 429, headers: { 'retry-after': '600' } } });
    const auth = createNativeAuth({ baseUrl: BASE, clientId: 'example-mobile', refreshEndpoint: 'token', store: createMemoryTokenStore({ ...near, pendingRefreshAttemptId: undefined }), fetch: server.fetch, now: () => clock });
    await auth.getAccessToken();
    clock = NOW + 61_000;
    await auth.getAccessToken();
    expect(server.count('POST /token')).toBe(1);
  });
});

describe('the Idempotency-Key from randomId is checked when it is made', () => {
  const mk = (randomId: () => string) => {
    const health = fakeHealthServer();
    const refreshToken = health.seed();
    const server = fakeServer({ 'POST /oauth/token': health.handler });
    const store = createMemoryTokenStore({ accessToken: '', refreshToken });
    const auth = createNativeAuth({ baseUrl: BASE, clientId: 'example-health', refreshEndpoint: 'oauth', store, fetch: server.fetch, now: () => NOW, randomId });
    return { server, store, auth, refreshToken };
  };

  test.each([
    ['too short', 'abc'],
    ['21 characters', 'a'.repeat(21)],
    ['201 characters', 'a'.repeat(201)],
    ['a space', `${'a'.repeat(30)} b`],
    ['non-ASCII', `${'a'.repeat(30)}é`],
    ['empty', ''],
  ])('%s: a clear error, nothing stored, nothing sent', async (_name, id) => {
    const { server, store, auth, refreshToken } = mk(() => id);
    await expect(auth.refresh()).rejects.toThrow(/Idempotency-Key/);
    await expect(auth.refresh()).rejects.not.toBeInstanceOf(SessionRefreshUnavailableError);
    expect(server.count('POST /oauth/token')).toBe(0);
    expect(await store.read()).toEqual({ accessToken: '', refreshToken });
  });

  test('22 and 200 printable characters are accepted', async () => {
    for (const id of ['a'.repeat(22), 'Z!~'.repeat(66) + 'ab']) {
      const { auth, server } = mk(() => id);
      await auth.refresh();
      expect(server.to('POST /oauth/token')[0]?.headers.get('idempotency-key')).toBe(id);
    }
  });
});

describe('the cooldown also covers a token that has ended', () => {
  test('after an outage, an ended token or a cold start rejects without calling the server until the cooldown is over', async () => {
    let clock = NOW;
    let up = false;
    const server = fakeServer({ 'POST /refresh': () => (up ? tokenReply('fresh', 'r2') : { status: 503, headers: { 'retry-after': '20' } }) });
    const store = createMemoryTokenStore({ accessToken: 'old', refreshToken: 'r1', expiresAt: NOW - 1 });
    const auth = createNativeAuth({ baseUrl: BASE, store, fetch: server.fetch, now: () => clock });
    await expect(auth.getAccessToken()).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    for (let i = 0; i < 5; i += 1) {
      const error = await auth.getAccessToken().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(SessionRefreshUnavailableError);
    }
    expect(server.count('POST /refresh')).toBe(1);
    const again = (await auth.getAccessToken().catch((e: unknown) => e)) as SessionRefreshUnavailableError;
    expect(again.retryable).toBe(true);
    expect(again.retryAfterSeconds).toBe(20);
    clock = NOW + 10_000;
    expect(((await auth.getAccessToken().catch((e: unknown) => e)) as SessionRefreshUnavailableError).retryAfterSeconds).toBe(10);
    clock = NOW + 21_000;
    up = true;
    expect(await auth.getAccessToken()).toBe('fresh');
    expect(server.count('POST /refresh')).toBe(2);
  });

  test('authFetch rejects the same way during the cooldown, without a request', async () => {
    const server = fakeServer({ 'POST /refresh': { status: 503 }, 'GET /api/me': () => json(200, {}) });
    const auth = createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore({ accessToken: '', refreshToken: 'r1' }), fetch: server.fetch, now: () => NOW });
    await expect(auth.authFetch('https://api.test/api/me')).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    await expect(auth.authFetch('https://api.test/api/me')).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    expect(server.count('POST /refresh')).toBe(1);
    expect(server.count('GET /api/me')).toBe(0);
  });

  test('an explicit refresh() always tries, and a good one ends the cooldown', async () => {
    let up = false;
    const server = fakeServer({ 'POST /refresh': () => (up ? tokenReply('fresh', 'r2') : { status: 503 }) });
    const auth = createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore({ accessToken: '', refreshToken: 'r1' }), fetch: server.fetch, now: () => NOW });
    await expect(auth.getAccessToken()).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    up = true;
    await auth.refresh();
    expect(server.count('POST /refresh')).toBe(2);
    expect(await auth.getAccessToken()).toBe('fresh');
  });

  test('a new sign-in ends the cooldown', async () => {
    const server = fakeServer({ 'POST /refresh': { status: 503 } });
    const auth = createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore({ accessToken: '', refreshToken: 'r1' }), fetch: server.fetch, now: () => NOW });
    await expect(auth.getAccessToken()).rejects.toBeInstanceOf(SessionRefreshUnavailableError);
    await auth.acceptTokens({ access_token: 'a2', refresh_token: 'r2', expires_in: 900 });
    expect(await auth.getAccessToken()).toBe('a2');
  });
});
