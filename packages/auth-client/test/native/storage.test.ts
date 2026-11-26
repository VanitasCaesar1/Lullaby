import { describe, expect, test } from 'vitest';
import { z } from 'zod';

import {
  createMemoryTokenStore,
  createSecureTokenStore,
  legacySnakeCaseCodec,
} from '../../src/native';
import { fakeSecureStore } from './fakes';

const tokens = { accessToken: 'a1', refreshToken: 'r1', expiresAt: 1_000_000, sessionId: 's1', userId: 'u1' };

describe('memory token store', () => {
  test('reads what was written, and null after clear', async () => {
    const store = createMemoryTokenStore();
    expect(await store.read()).toBeNull();
    await store.write(tokens);
    expect(await store.read()).toEqual(tokens);
    await store.clear();
    expect(await store.read()).toBeNull();
  });

  test('a seeded store starts signed in', async () => {
    expect(await createMemoryTokenStore(tokens).read()).toEqual(tokens);
  });

  test('a read is a copy: mutating it does not change the store', async () => {
    const store = createMemoryTokenStore(tokens);
    const read = await store.read();
    if (read) read.refreshToken = 'tampered';
    expect((await store.read())?.refreshToken).toBe('r1');
  });
});

describe('secure token store', () => {
  test('writes one JSON value under the key, with the keychain options, and reads it back after a restart', async () => {
    const secureStore = fakeSecureStore();
    const options = { keychainAccessible: 'WHEN_UNLOCKED_THIS_DEVICE_ONLY' };
    const first = createSecureTokenStore({ secureStore, key: 'lullaby_tokens', options });
    await first.write(tokens);
    const set = secureStore.log.filter((l) => l.op === 'set');
    expect(set).toHaveLength(1);
    expect(set[0]?.key).toBe('lullaby_tokens');
    expect(set[0]?.options).toEqual(options);

    const second = createSecureTokenStore({ secureStore, key: 'lullaby_tokens', options });
    expect(await second.read()).toEqual(tokens);
  });

  test('nothing in the store reads as signed out; garbage and a record with no refresh token read as signed out', async () => {
    for (const raw of [undefined, 'not json', '{}', '{"v":1,"accessToken":"x"}', '[]', '{"v":1,"refreshToken":""}']) {
      const secureStore = fakeSecureStore(raw === undefined ? {} : { lullaby_tokens: raw });
      expect(await createSecureTokenStore({ secureStore }).read()).toBeNull();
    }
  });

  test('persistAccessToken: false keeps the access token out of the keychain but in memory', async () => {
    const secureStore = fakeSecureStore();
    const store = createSecureTokenStore({ secureStore, persistAccessToken: false });
    await store.write(tokens);
    expect(secureStore.data.get('lullaby_tokens')).not.toContain('a1');
    expect((await store.read())?.accessToken).toBe('a1');
    // after a restart only the refresh token is there: the access token is empty, to be refreshed
    const restarted = createSecureTokenStore({ secureStore, persistAccessToken: false });
    const cold = await restarted.read();
    expect(cold?.refreshToken).toBe('r1');
    expect(cold?.accessToken).toBe('');
  });

  test('concurrent first reads go to the keychain once', async () => {
    const secureStore = fakeSecureStore({ lullaby_tokens: JSON.stringify({ v: 1, ...tokens }) });
    const store = createSecureTokenStore({ secureStore });
    const reads = await Promise.all(Array.from({ length: 8 }, () => store.read()));
    expect(reads.every((r) => r?.refreshToken === 'r1')).toBe(true);
    expect(secureStore.log.filter((l) => l.op === 'get')).toHaveLength(1);
  });

  test('a read that began before a write cannot put the older value back', async () => {
    const secureStore = fakeSecureStore({ lullaby_tokens: JSON.stringify({ v: 1, ...tokens }) });
    const store = createSecureTokenStore({ secureStore });
    let release!: () => void;
    secureStore.hold(new Promise<void>((r) => (release = r)));
    const slowRead = store.read();
    await store.write({ ...tokens, accessToken: 'a2', refreshToken: 'r2' });
    release();
    expect((await slowRead)?.refreshToken).toBe('r2');
    expect((await store.read())?.refreshToken).toBe('r2');
  });

  test('clear forgets the cache and deletes the key; a failed delete is thrown and the next read looks again', async () => {
    const secureStore = fakeSecureStore();
    const store = createSecureTokenStore({ secureStore });
    await store.write(tokens);
    await store.clear();
    expect(secureStore.data.has('lullaby_tokens')).toBe(false);
    expect(await store.read()).toBeNull();

    await store.write(tokens);
    secureStore.deleteItemAsync = async () => {
      throw new Error('keychain locked');
    };
    await expect(store.clear()).rejects.toThrow('keychain locked');
    // storage still holds the session, so the next read must say so rather than serve a stale "signed out"
    expect((await store.read())?.refreshToken).toBe('r1');
  });

  test('a failed write forgets the cache so storage decides', async () => {
    const secureStore = fakeSecureStore();
    const store = createSecureTokenStore({ secureStore });
    await store.write(tokens);
    secureStore.setItemAsync = async () => {
      throw new Error('disk full');
    };
    await expect(store.write({ ...tokens, refreshToken: 'r9' })).rejects.toThrow('disk full');
    expect((await store.read())?.refreshToken).toBe('r1');
  });

  test('the legacy snake_case codec reads example-mobile-legacy\'s stored session and writes the same fields', async () => {
    const stored = JSON.stringify({
      access_token: 'a1',
      refresh_token: 'r1',
      expires_at: 1_000_000,
      token_type: 'Bearer',
      user_id: 'u1',
      stored_at: 5,
    });
    const secureStore = fakeSecureStore({ lullaby_tokens: stored });
    const store = createSecureTokenStore({ secureStore, codec: legacySnakeCaseCodec });
    expect(await store.read()).toMatchObject({ accessToken: 'a1', refreshToken: 'r1', expiresAt: 1_000_000, userId: 'u1' });

    await store.write({ accessToken: 'a2', refreshToken: 'r2', expiresAt: 2_000_000, userId: 'u1' });
    expect(JSON.parse(secureStore.data.get('lullaby_tokens') ?? '{}')).toMatchObject({
      access_token: 'a2',
      refresh_token: 'r2',
      expires_at: 2_000_000,
      token_type: 'Bearer',
      user_id: 'u1',
    });
  });
});

describe('the keychain options go to every call, not only the write', () => {
  test('getItemAsync, setItemAsync and deleteItemAsync all get keychainService and keychainAccessible', async () => {
    const secureStore = fakeSecureStore();
    const options = { keychainService: 'example.app.auth', keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' };
    const first = createSecureTokenStore({ secureStore, options });
    await first.write(tokens);
    await first.clear();
    const second = createSecureTokenStore({ secureStore, options });
    await second.read(); // a cold start reads from the keychain
    expect(secureStore.log.map((l) => [l.op, l.options])).toEqual([
      ['set', options],
      ['delete', options],
      ['get', options],
    ]);
  });
});

describe('the snake_case codec writes what an app\'s own strict schema accepts, so a rollback still signs in', () => {
  // A typical pre-package schema for a stored token pair
  const legacySchema = z.object({
    access_token: z.string().min(1),
    refresh_token: z.string().min(1),
    expires_in: z.number().optional(),
    expires_at: z.number(),
    token_type: z.string().default('Bearer'),
    session_id: z.string().optional(),
    user_id: z.string().optional(),
    stored_at: z.number().optional(),
  });

  test('a full session', () => {
    const raw = legacySnakeCaseCodec.encode(tokens, { persistAccessToken: true });
    expect(legacySchema.parse(JSON.parse(raw))).toMatchObject({ access_token: 'a1', refresh_token: 'r1', expires_at: 1_000_000, user_id: 'u1' });
  });

  test('no expiry known: expires_at is still a number, and the old app refreshes before using the token', () => {
    const raw = legacySnakeCaseCodec.encode({ accessToken: 'a1', refreshToken: 'r1' }, { persistAccessToken: true });
    const parsed = legacySchema.parse(JSON.parse(raw));
    expect(parsed.expires_at).toBeLessThan(Date.now()); // such an app refreshes when expires_at < now + 120 s
    expect(raw).not.toContain('undefined');
  });

  test('no access token (a cold start before the first refresh): the record still parses and holds the refresh token', () => {
    const raw = legacySnakeCaseCodec.encode({ accessToken: '', refreshToken: 'r1', userId: 'u1' }, { persistAccessToken: true });
    const parsed = legacySchema.parse(JSON.parse(raw));
    expect(parsed.refresh_token).toBe('r1');
    expect(parsed.access_token.length).toBeGreaterThan(0);
    expect(parsed.expires_at).toBeLessThan(Date.now());
  });

  test('read back by this codec: no access token stays none; a token of unknown expiry reads as already expired (refresh first)', () => {
    const none = legacySnakeCaseCodec.decode(legacySnakeCaseCodec.encode({ accessToken: '', refreshToken: 'r1' }, { persistAccessToken: true }));
    expect(none).toEqual({ accessToken: '', refreshToken: 'r1' });
    const unknown = legacySnakeCaseCodec.decode(legacySnakeCaseCodec.encode({ accessToken: 'a1', refreshToken: 'r1' }, { persistAccessToken: true }));
    expect(unknown).toEqual({ accessToken: 'a1', refreshToken: 'r1', expiresAt: 0 });
  });

  test('a record written by the app itself is still read', () => {
    const back = legacySnakeCaseCodec.decode(JSON.stringify({ access_token: 'a', refresh_token: 'r', expires_at: 5, token_type: 'Bearer', user_id: 'u', stored_at: 1 }));
    expect(back).toEqual({ accessToken: 'a', refreshToken: 'r', expiresAt: 5, userId: 'u' });
  });
});
