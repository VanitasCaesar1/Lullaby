import { afterEach, describe, expect, test } from 'vitest';

import { AuthApiError, changePassword, createAuthClient, getProfile, singleFlight } from '../src';
import type { Tokens } from '../src';
import { CLIENT_VERSION } from '../src/version';
import { startStub } from './stub';
import type { Stub } from './stub';

let stub: Stub | undefined;
afterEach(async () => {
  await stub?.close();
  stub = undefined;
});

function harness(options: { clientHeader?: boolean } = {}) {
  let tokens: Tokens | null = { accessToken: 'old', refreshToken: 'refresh-1' };
  const expired: AuthApiError[] = [];
  const stored: Tokens[] = [];
  return {
    expired,
    stored,
    options: (url: string) => ({
      baseUrl: url,
      getTokens: () => tokens,
      setTokens: (t: Tokens) => {
        tokens = t;
        stored.push(t);
      },
      onSessionExpired: (e: AuthApiError) => expired.push(e),
      ...options,
    }),
  };
}

const refreshCalls = (s: Stub) => s.seen.filter((r) => r.path === '/refresh');

describe('401 token_stale', () => {
  test('with X-Lullaby-Client set, one refresh and one retry with the new token', async () => {
    stub = await startStub();
    const h = harness();
    const auth = createAuthClient(h.options(stub.url));

    const { data } = await getProfile({ client: auth.client, throwOnError: true });

    expect(data).toEqual({ id: 'u1' });
    expect(refreshCalls(stub)).toHaveLength(1);
    expect(JSON.parse(refreshCalls(stub)[0]!.body)).toEqual({ refresh_token: 'refresh-1' });
    const profile = stub.seen.filter((r) => r.path === '/profile');
    expect(profile.map((r) => r.authorization)).toEqual(['Bearer old', 'Bearer fresh']);
    expect(profile.every((r) => r.clientHeader === CLIENT_VERSION)).toBe(true);
    expect(h.stored).toEqual([{ accessToken: 'fresh', refreshToken: 'refresh-2' }]);
  });

  test('the retry of a request with a body sends the same body', async () => {
    stub = await startStub();
    const auth = createAuthClient(harness().options(stub.url));
    const body = { current_password: 'a', new_password: 'b' };

    const { data } = await changePassword({ client: auth.client, body, throwOnError: true });

    expect(data).toMatchObject({ echoed: body });
    const puts = stub.seen.filter((r) => r.path === '/password');
    expect(puts).toHaveLength(2);
    expect(puts.map((r) => JSON.parse(r.body))).toEqual([body, body]);
  });

  test('without the header the answer is passed through: no refresh, no retry', async () => {
    stub = await startStub();
    const auth = createAuthClient(harness({ clientHeader: false }).options(stub.url));

    const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e) => e);

    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.status).toBe(401);
    expect(error.kind).toBe('plain');
    expect(error.message).toBe('Invalid or expired token');
    expect(stub.seen.filter((r) => r.path === '/profile')).toHaveLength(1);
    expect(refreshCalls(stub)).toHaveLength(0);
    expect(stub.seen[0]!.clientHeader).toBeUndefined();
  });

  test('without the header even a token_stale answer is passed through untouched', async () => {
    stub = await startStub({ staleToAll: true });
    const auth = createAuthClient(harness({ clientHeader: false }).options(stub.url));

    const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e) => e);

    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.isTokenStale).toBe(true);
    expect(stub.seen.filter((r) => r.path === '/profile')).toHaveLength(1);
    expect(refreshCalls(stub)).toHaveLength(0);
  });

  test('one refresh is in flight however many requests meet token_stale', async () => {
    stub = await startStub({ refreshDelayMs: 80 });
    const auth = createAuthClient(harness().options(stub.url));

    const results = await Promise.all(
      Array.from({ length: 8 }, () => getProfile({ client: auth.client, throwOnError: true })),
    );

    expect(results.every((r) => (r.data as { id: string }).id === 'u1')).toBe(true);
    expect(refreshCalls(stub)).toHaveLength(1);
    // Every request was retried exactly once.
    expect(stub.seen.filter((r) => r.path === '/profile')).toHaveLength(16);
  });

  test('a refresh after the first has settled is a new one', async () => {
    stub = await startStub();
    const auth = createAuthClient(harness().options(stub.url));
    await auth.refresh();
    await auth.refresh();
    expect(refreshCalls(stub)).toHaveLength(2);
  });

  test('a second token_stale after the retry is returned, not retried again', async () => {
    stub = await startStub({ alwaysStale: true });
    const auth = createAuthClient(harness().options(stub.url));

    const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e) => e);

    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.isTokenStale).toBe(true);
    expect(refreshCalls(stub)).toHaveLength(1);
    expect(stub.seen.filter((r) => r.path === '/profile')).toHaveLength(2);
  });

  test('a refused refresh ends the session and its error is thrown', async () => {
    stub = await startStub({ refuseRefresh: true });
    const h = harness();
    const auth = createAuthClient(h.options(stub.url));

    const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e) => e);

    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.status).toBe(401);
    expect(error.kind).toBe('plain');
    expect(h.expired).toHaveLength(1);
    expect(h.stored).toHaveLength(0);
    expect(stub.seen.filter((r) => r.path === '/profile')).toHaveLength(1);
  });

  test('a network failure while refreshing is not a signed-out session', async () => {
    stub = await startStub();
    const h = harness();
    const auth = createAuthClient({
      ...h.options(stub.url),
      fetch: async (input, init) => {
        const request = input instanceof Request ? input : new Request(input, init);
        if (new URL(request.url).pathname === '/refresh') throw new TypeError('offline');
        return fetch(request);
      },
    });

    const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e) => e);

    expect(error).toBeInstanceOf(TypeError);
    expect(h.expired).toHaveLength(0);
  });
});

describe('singleFlight', () => {
  test('shares a running call and starts a fresh one after it settles', async () => {
    let runs = 0;
    const once = singleFlight(async () => {
      runs += 1;
      await new Promise((r) => setTimeout(r, 10));
      return runs;
    });
    const [a, b] = await Promise.all([once(), once()]);
    expect([a, b]).toEqual([1, 1]);
    expect(await once()).toBe(2);
  });

  test('a rejected run is not cached', async () => {
    let runs = 0;
    const flaky = singleFlight(async () => {
      runs += 1;
      if (runs === 1) throw new Error('first');
      return runs;
    });
    await expect(flaky()).rejects.toThrow('first');
    expect(await flaky()).toBe(2);
  });
});
