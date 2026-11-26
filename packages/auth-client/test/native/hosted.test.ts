import { createHash } from 'node:crypto';

import { describe, expect, test, vi } from 'vitest';

import { AuthApiError } from '../../src';
import {
  HostedFlowError,
  createHostedFlow,
  createMemoryKeyValue,
  createMemoryTokenStore,
  createNativeAuth,
  createSecureKeyValue,
  isRedirectTo,
  webCrypto,
} from '../../src/native';
import { fakeHealthServer, fakeSecureStore, fakeServer, json, loseAnswer } from './fakes';

const BASE = 'https://auth.test';
const REDIRECT = 'examplehealth://auth/callback';
const sha256b64url = (s: string) => createHash('sha256').update(s).digest('base64url');

function setup(
  opts: { kv?: ReturnType<typeof createMemoryKeyValue>; now?: () => number; routes?: Parameters<typeof fakeServer>[0]; auth?: Record<string, unknown> } = {},
) {
  const server = fakeServer(
    opts.routes ?? {
      'POST /oauth/token': () => json(200, { access_token: 'a', refresh_token: 'r', token_type: 'Bearer', expires_in: 900, session_id: 's' }),
    },
  );
  const store = createMemoryTokenStore();
  const auth = createNativeAuth({ baseUrl: BASE, store, fetch: server.fetch, ...(opts.auth ?? {}) });
  const kv = opts.kv ?? createMemoryKeyValue();
  const flow = createHostedFlow({
    auth,
    baseUrl: BASE,
    clientId: 'example-health',
    redirectUri: REDIRECT,
    store: kv,
    crypto: webCrypto(),
    now: opts.now,
  });
  /** What the app's storage holds for the sign-in in progress (the verifier is only ever read here, by the test). */
  const kept = async () => JSON.parse((await kv.get()) ?? 'null') as { verifier: string; state: string; attemptId?: string } | null;
  return { server, store, auth, flow, kv, kept };
}

describe('begin', () => {
  test('builds the authorize URL with PKCE S256 and a state, and keeps verifier and state', async () => {
    const { flow, kept } = setup();
    const { url, state } = await flow.begin({ scope: 'openid profile' });
    const u = new URL(url);
    expect(u.origin + u.pathname).toBe(`${BASE}/oauth/authorize`);
    expect(u.searchParams.get('response_type')).toBe('code');
    expect(u.searchParams.get('client_id')).toBe('example-health');
    expect(u.searchParams.get('redirect_uri')).toBe(REDIRECT);
    expect(u.searchParams.get('code_challenge_method')).toBe('S256');
    expect(u.searchParams.get('state')).toBe(state);
    expect(u.searchParams.get('scope')).toBe('openid profile');
    expect(state.length).toBeGreaterThanOrEqual(32);
    // the challenge is the S256 of the verifier we kept
    const held = await kept();
    expect(held?.verifier.length).toBeGreaterThanOrEqual(43);
    expect(u.searchParams.get('code_challenge')).toBe(sha256b64url(held?.verifier ?? ''));
    // the verifier is never in the URL
    expect(url).not.toContain(held?.verifier ?? 'x');
  });

  test('every begin has its own state and verifier, and a new begin replaces the one before', async () => {
    const { flow } = setup();
    const a = await flow.begin();
    const b = await flow.begin();
    expect(a.state).not.toBe(b.state);
    const stale = await flow.complete(`${REDIRECT}?code=c&state=${a.state}`).catch((e: unknown) => e);
    expect(stale).toBeInstanceOf(HostedFlowError);
    expect((stale as HostedFlowError).code).toBe('state_mismatch');
  });
});

describe('complete (the deep link coming back)', () => {
  test('a matching state gives the code and the verifier, and the transaction is spent', async () => {
    const { flow, kept } = setup();
    const { state } = await flow.begin({ returnTo: { name: 'profileSecurity' } });
    const held = await kept();
    const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}&iss=${encodeURIComponent(BASE)}`);
    expect(result).toMatchObject({ code: 'abc', verifier: held?.verifier, redirectUri: REDIRECT, returnTo: { name: 'profileSecurity' } });
    expect(await flow.peek()).toBeNull();
    // replaying the same link finds no transaction
    await expect(flow.complete(`${REDIRECT}?code=abc&state=${state}`)).rejects.toMatchObject({ code: 'no_transaction' });
  });

  test('a state that does not match is refused, and the transaction is spent so the real link cannot be replayed into it', async () => {
    const { flow } = setup();
    const { state } = await flow.begin();
    await expect(flow.complete(`${REDIRECT}?code=abc&state=${'x'.repeat(state.length)}`)).rejects.toMatchObject({ name: 'HostedFlowError', code: 'state_mismatch' });
    expect(await flow.peek()).toBeNull();
    await expect(flow.complete(`${REDIRECT}?code=abc&state=${state}`)).rejects.toMatchObject({ code: 'no_transaction' });
  });

  test('a missing state or code is refused', async () => {
    for (const query of ['code=abc', 'state=SSS', '']) {
      const { flow } = setup();
      const { state } = await flow.begin();
      await expect(flow.complete(`${REDIRECT}?${query.replace('SSS', state)}`)).rejects.toBeInstanceOf(HostedFlowError);
    }
  });

  test('an issuer that is not this Lullaby is refused when the link names one', async () => {
    const { flow } = setup();
    const { state } = await flow.begin();
    await expect(flow.complete(`${REDIRECT}?code=abc&state=${state}&iss=${encodeURIComponent('https://evil.example')}`)).rejects.toMatchObject({ code: 'issuer_mismatch' });
  });

  test('requireIssuer refuses a link with no iss', async () => {
    const server = fakeServer({});
    const auth = createNativeAuth({ baseUrl: BASE, store: createMemoryTokenStore(), fetch: server.fetch });
    const flow = createHostedFlow({ auth, baseUrl: BASE, clientId: 'c', redirectUri: REDIRECT, store: createMemoryKeyValue(), crypto: webCrypto(), requireIssuer: true });
    const { state } = await flow.begin();
    await expect(flow.complete(`${REDIRECT}?code=abc&state=${state}`)).rejects.toMatchObject({ code: 'issuer_mismatch' });
  });

  test('an expired transaction (5 minutes) is refused', async () => {
    let now = 1_000_000;
    const { flow } = setup({ now: () => now });
    const { state } = await flow.begin();
    now += 5 * 60_000 + 1;
    await expect(flow.complete(`${REDIRECT}?code=abc&state=${state}`)).rejects.toMatchObject({ code: 'expired' });
  });

  test('error=access_denied is a cancel, any other error is carried, and both spend the transaction', async () => {
    const a = setup();
    const first = await a.flow.begin();
    await expect(a.flow.complete(`${REDIRECT}?error=access_denied&state=${first.state}`)).rejects.toMatchObject({ code: 'cancelled' });
    expect(await a.flow.peek()).toBeNull();

    const b = setup();
    const second = await b.flow.begin();
    const error = (await b.flow.complete(`${REDIRECT}?error=server_error&error_description=down&state=${second.state}`).catch((e: unknown) => e)) as HostedFlowError;
    expect(error.code).toBe('server_error');
    expect(await b.flow.peek()).toBeNull();
  });

  test('an error response whose state does not match is a state mismatch, not a trusted error', async () => {
    const { flow } = setup();
    await flow.begin();
    await expect(flow.complete(`${REDIRECT}?error=access_denied&state=forged`)).rejects.toMatchObject({ code: 'state_mismatch' });
  });

  test('a link for another redirect is refused and leaves the transaction alone', async () => {
    const { flow } = setup();
    const { state } = await flow.begin();
    await expect(flow.complete(`examplehealth://other?code=abc&state=${state}`)).rejects.toMatchObject({ code: 'wrong_redirect' });
    expect(await flow.peek()).not.toBeNull();
  });

  test('a transaction survives a restart when kept in secure storage, and a fresh process still checks the state', async () => {
    const secureStore = fakeSecureStore();
    const kv = () => createSecureKeyValue({ secureStore, key: 'lullaby_oauth_txn' });
    const first = setup({ kv: kv() });
    const { state } = await first.flow.begin();
    expect(secureStore.data.get('lullaby_oauth_txn')).toBeTruthy();

    const second = setup({ kv: kv() });
    await expect(second.flow.complete(`${REDIRECT}?code=abc&state=nope-${state}`)).rejects.toMatchObject({ code: 'state_mismatch' });
    expect(secureStore.data.has('lullaby_oauth_txn')).toBe(false);

    const third = setup({ kv: kv() });
    const again = await third.flow.begin();
    const restarted = setup({ kv: kv() });
    expect(await restarted.flow.complete(`${REDIRECT}?code=abc&state=${again.state}`)).toMatchObject({ code: 'abc' });
  });
});

describe('exchange and sign-in', () => {
  test('exchange posts the code with the verifier and stores the tokens', async () => {
    const { server, store, flow, kept } = setup();
    const { state } = await flow.begin();
    const held = await kept();
    const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}`);
    const tokens = await flow.exchange(result);
    expect(tokens).toMatchObject({ accessToken: 'a', refreshToken: 'r' });
    expect(await store.read()).toMatchObject({ refreshToken: 'r' });
    const form = server.to('POST /oauth/token')[0]?.form;
    expect(Object.fromEntries(form ?? [])).toEqual({
      grant_type: 'authorization_code',
      code: 'abc',
      code_verifier: held?.verifier,
      client_id: 'example-health',
      redirect_uri: REDIRECT,
    });
  });

  test('a refused code is an AuthApiError and stores nothing', async () => {
    const { store, flow } = setup({ routes: { 'POST /oauth/token': { status: 400, body: { error: 'invalid_grant', error_description: 'code spent' } } } });
    const { state } = await flow.begin();
    const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}`);
    await expect(flow.exchange(result)).rejects.toBeInstanceOf(AuthApiError);
    expect(await store.read()).toBeNull();
  });

  test('signIn drives begin, the browser, complete and exchange; a dismissed browser is a cancel and leaves nothing behind', async () => {
    const { flow, store } = setup();
    const opened: string[] = [];
    const ok = await flow.signIn({
      openAuthSession: async (url) => {
        opened.push(url);
        const state = new URL(url).searchParams.get('state');
        return { type: 'success', url: `${REDIRECT}?code=abc&state=${state}&iss=${encodeURIComponent(BASE)}` };
      },
    });
    expect(ok.status).toBe('signed_in');
    expect(opened).toHaveLength(1);
    expect(await store.read()).toMatchObject({ refreshToken: 'r' });

    const other = setup();
    const cancelled = await other.flow.signIn({ openAuthSession: async () => ({ type: 'cancel' }) });
    expect(cancelled.status).toBe('cancel');
    expect(await other.flow.peek()).toBeNull();
    expect(await other.store.read()).toBeNull();
  });

  test('signIn with a forged return refuses it and signs nobody in', async () => {
    const { flow, store, server } = setup();
    await expect(
      flow.signIn({ openAuthSession: async () => ({ type: 'success', url: `${REDIRECT}?code=abc&state=forged` }) }),
    ).rejects.toMatchObject({ code: 'state_mismatch' });
    expect(server.count('POST /oauth/token')).toBe(0);
    expect(await store.read()).toBeNull();
  });
});

describe('isRedirectTo', () => {
  test('matches the scheme, host and path of the redirect, whatever the query', () => {
    expect(isRedirectTo(`${REDIRECT}?code=1&state=2`, REDIRECT)).toBe(true);
    expect(isRedirectTo(REDIRECT, REDIRECT)).toBe(true);
    expect(isRedirectTo('examplehealth://auth/other?code=1', REDIRECT)).toBe(false);
    expect(isRedirectTo('https://evil.example/auth/callback', REDIRECT)).toBe(false);
    expect(isRedirectTo('not a url', REDIRECT)).toBe(false);
  });
});

describe('peek never hands out the PKCE verifier', () => {
  test('it gives the state and returnTo only', async () => {
    const { flow, kept } = setup();
    const { state } = await flow.begin({ returnTo: { name: 'profileSecurity' } });
    const held = await flow.peek();
    expect(held).toEqual({ state, returnTo: { name: 'profileSecurity' } });
    expect(JSON.stringify(held)).not.toContain((await kept())?.verifier ?? 'x');
    expect(Object.keys(held ?? {})).not.toContain('verifier');
  });
});

describe('a doubled deep link (Android can deliver the same intent twice)', () => {
  const slowKv = () => {
    const kv = createMemoryKeyValue();
    const get = kv.get;
    kv.get = async () => {
      const value = await get();
      await new Promise((r) => setTimeout(r, 5)); // both returns read the transaction before either deletes it
      return value;
    };
    return kv;
  };

  test('two returns at once give one result, and one exchange sends one request', async () => {
    const health = fakeHealthServer();
    health.issueCode('abc');
    const { flow, server, store } = setup({ kv: slowKv(), routes: { 'POST /oauth/token': health.handler } });
    const { state } = await flow.begin();
    const link = `${REDIRECT}?code=abc&state=${state}&iss=${encodeURIComponent(BASE)}`;
    const [a, b] = await Promise.all([flow.complete(link), flow.complete(link)]);
    expect(b).toBe(a);
    const [x, y] = await Promise.all([flow.exchange(a), flow.exchange(b)]);
    expect(y).toEqual(x);
    expect(server.count('POST /oauth/token')).toBe(1);
    expect(await store.read()).toMatchObject({ refreshToken: 'health-r1' });
  });

  test('the second of two returns that were forged is refused the same way, and neither exchanges', async () => {
    const { flow, server } = setup({ kv: slowKv() });
    await flow.begin();
    const link = `${REDIRECT}?code=abc&state=forged`;
    const outcomes = await Promise.all([flow.complete(link).catch((e: unknown) => e), flow.complete(link).catch((e: unknown) => e)]);
    for (const outcome of outcomes) expect(outcome).toMatchObject({ code: 'state_mismatch' });
    expect(server.count('POST /oauth/token')).toBe(0);
  });

  test('a replay after the first has settled is still no_transaction', async () => {
    const { flow } = setup();
    const { state } = await flow.begin();
    const link = `${REDIRECT}?code=abc&state=${state}`;
    await flow.complete(link);
    await expect(flow.complete(link)).rejects.toMatchObject({ code: 'no_transaction' });
  });
});

describe("example-health's code exchange carries an Idempotency-Key (the attempt id kept in the transaction)", () => {
  test('exchange sends a valid key from the transaction, form fields as before', async () => {
    const health = fakeHealthServer();
    health.issueCode('abc');
    const { flow, server, store, kept } = setup({ routes: { 'POST /oauth/token': health.handler } });
    const { state } = await flow.begin();
    const attempt = (await kept())?.attemptId;
    expect(attempt?.length).toBeGreaterThanOrEqual(22);
    const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}`);
    expect(result.attemptId).toBe(attempt);
    await flow.exchange(result);
    expect(server.to('POST /oauth/token')[0]?.headers.get('idempotency-key')).toBe(attempt);
    expect(await store.read()).toMatchObject({ refreshToken: 'health-r1', sessionId: expect.any(String) });
  });

  test('every begin has a new attempt id', async () => {
    const { flow, kept } = setup();
    await flow.begin();
    const a = (await kept())?.attemptId;
    await flow.begin();
    expect((await kept())?.attemptId).not.toBe(a);
  });

  test('a lost answer is retried once with the same key and recovers the tokens (the code is spent by the first try)', async () => {
    const health = fakeHealthServer();
    health.issueCode('abc');
    const { flow, server, store } = setup({ routes: { 'POST /oauth/token': loseAnswer(health.handler, 1) } });
    const { state } = await flow.begin();
    const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}`);
    const tokens = await flow.exchange(result);
    expect(tokens.refreshToken).toBe('health-r1');
    const keys = server.to('POST /oauth/token').map((c) => c.headers.get('idempotency-key'));
    expect(keys).toHaveLength(2);
    expect(keys[0]).toBe(keys[1]);
    expect(await store.read()).toMatchObject({ refreshToken: 'health-r1' });
  });

  test('the caller can retry exchange(result) after two lost answers: still the same key', async () => {
    const health = fakeHealthServer();
    health.issueCode('abc');
    const { flow, server } = setup({ routes: { 'POST /oauth/token': loseAnswer(health.handler, 2) } });
    const { state } = await flow.begin();
    const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}`);
    await expect(flow.exchange(result)).rejects.toBeInstanceOf(TypeError);
    await expect(flow.exchange(result)).resolves.toMatchObject({ refreshToken: 'health-r1' });
    expect(new Set(server.to('POST /oauth/token').map((c) => c.headers.get('idempotency-key'))).size).toBe(1);
  });
});

describe('the exchange goes through the adapter\'s transport', () => {
  test('X-Lullaby-Client and the app\'s device headers are sent', async () => {
    const { flow, server } = setup({ auth: { headers: async () => ({ 'X-Device-ID': 'dev-1' }) } });
    const { state } = await flow.begin();
    await flow.exchange(await flow.complete(`${REDIRECT}?code=abc&state=${state}`));
    const call = server.to('POST /oauth/token')[0];
    expect(call?.headers.get('x-lullaby-client')).toMatch(/^\d+\.\d+\.\d+$/);
    expect(call?.headers.get('x-device-id')).toBe('dev-1');
  });

  test('a hung exchange is cut off by the timeout', async () => {
    vi.useFakeTimers();
    try {
      const { flow } = setup({ routes: { 'POST /oauth/token': () => new Promise<never>(() => undefined) }, auth: { refreshTimeoutMs: 1_000 } });
      const { state } = await flow.begin();
      const result = await flow.complete(`${REDIRECT}?code=abc&state=${state}`);
      const outcome = flow.exchange(result).catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(3_000);
      expect(await outcome).toBeInstanceOf(Error);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('the keychain key-value gets the storage options on every call', () => {
  test('get, set and delete', async () => {
    const secure = fakeSecureStore();
    const options = { keychainService: 'lullaby.auth', keychainAccessible: 'after-first-unlock' };
    const kv = createSecureKeyValue({ secureStore: secure, options });
    await kv.set('v');
    await kv.get();
    await kv.delete();
    expect(secure.log.map((l) => [l.op, l.options])).toEqual([
      ['set', options],
      ['get', options],
      ['delete', options],
    ]);
  });
});
