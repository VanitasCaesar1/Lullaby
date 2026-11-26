// Runs the built native entry (../dist/native) under the jest-expo preset: the single-flight refresh, the token-refusal
// replay and the PKCE state check in the React Native runtime's fetch/Request/Response/URL. Plain objects stand in for
// expo-secure-store; no network, no simulator.
import { AuthApiError, getProfile } from '@treato-private-limited/auth-client';
import {
  createHostedFlow,
  createMemoryKeyValue,
  createNativeAuth,
  createSecureTokenStore,
  webCrypto,
} from '@treato-private-limited/auth-client/native';

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function keychain() {
  const data = new Map<string, string>();
  return {
    getItemAsync: async (k: string) => data.get(k) ?? null,
    setItemAsync: async (k: string, v: string) => void data.set(k, v),
    deleteItemAsync: async (k: string) => void data.delete(k),
  };
}

test('a refused token is refreshed once through the keychain store, and the call is replayed', async () => {
  const seen: string[] = [];
  const store = createSecureTokenStore({ secureStore: keychain() });
  await store.write({ accessToken: 'old', refreshToken: 'r1', expiresAt: Date.now() + 600_000 });
  const auth = createNativeAuth({
    baseUrl: 'https://auth.test',
    store,
    fetch: async (input, init) => {
      const request = input instanceof Request ? input : new Request(input, init);
      const path = new URL(request.url).pathname;
      seen.push(`${request.method} ${path} ${request.headers.get('authorization') ?? '-'}`);
      if (path === '/refresh') return json(200, { access_token: 'fresh', refresh_token: 'r2', token_type: 'Bearer', expires_in: 900, session_id: 's' });
      return request.headers.get('authorization') === 'Bearer fresh' ? json(200, { id: 'u1' }) : json(401, { error: 'Unauthorized' });
    },
  });
  const { data } = await getProfile({ client: auth.client, throwOnError: true });
  expect(data).toEqual({ id: 'u1' });
  expect(seen).toEqual(['GET /profile Bearer old', 'POST /refresh -', 'GET /profile Bearer fresh']);
  expect((await store.read())?.refreshToken).toBe('r2');
});

test('another 401 body is an answer: AuthApiError, no refresh', async () => {
  const store = createSecureTokenStore({ secureStore: keychain() });
  await store.write({ accessToken: 'old', refreshToken: 'r1', expiresAt: Date.now() + 600_000 });
  let refreshes = 0;
  const auth = createNativeAuth({
    baseUrl: 'https://auth.test',
    store,
    fetch: async (input, init) => {
      const request = input instanceof Request ? input : new Request(input, init);
      if (new URL(request.url).pathname === '/refresh') refreshes += 1;
      return json(401, { error: 'invalid_code', message: 'Wrong code' });
    },
  });
  const error = await getProfile({ client: auth.client, throwOnError: true }).catch((e) => e);
  expect(error).toBeInstanceOf(AuthApiError);
  expect(refreshes).toBe(0);
});

test('the hosted flow refuses a return whose state is not the one kept', async () => {
  const store = createSecureTokenStore({ secureStore: keychain() });
  const auth = createNativeAuth({ baseUrl: 'https://auth.test', store });
  const flow = createHostedFlow({
    auth,
    baseUrl: 'https://auth.test',
    clientId: 'treato-health',
    redirectUri: 'treatohealth://auth/callback',
    store: createMemoryKeyValue(),
    crypto: webCrypto(),
  });
  const { url, state } = await flow.begin();
  expect(new URL(url).searchParams.get('code_challenge_method')).toBe('S256');
  await expect(flow.complete('treatohealth://auth/callback?code=c&state=forged')).rejects.toMatchObject({ code: 'state_mismatch' });
  await expect(flow.complete(`treatohealth://auth/callback?code=c&state=${state}`)).rejects.toMatchObject({ code: 'no_transaction' });
});
