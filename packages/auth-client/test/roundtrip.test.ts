// Skipped unless AUTH_CLIENT_E2E_URL names a running lullaby (scripts/e2e.sh starts one on a
// throwaway lullaby_test_* database and sets it). The generated calls and Zod schemas meet the
// real server: identify, password sign-in, refresh, logout, and the OTP routes' refusals.
import { randomUUID } from 'node:crypto';

import { describe, expect, test } from 'vitest';

import {
  AuthApiError,
  createAuthClient,
  emailOtpVerify,
  getProfile,
  identify,
  login,
  logout,
  otpSend,
  otpVerify,
  schemas,
} from '../src';
import type { Tokens } from '../src';

const baseUrl = process.env.AUTH_CLIENT_E2E_URL;
// Common example passwords are in breach lists and refused at registration.
const PASSWORD = 'Lullaby-e2e-Kx7!quartz-lantern-91';

describe.skipIf(!baseUrl)('round trip against a running lullaby', () => {
  // A loopback caller may state its client address; one per run keeps the rate limits apart.
  const n = randomUUID().replaceAll('-', '');
  const realIp = `198.18.${parseInt(n.slice(0, 2), 16)}.${parseInt(n.slice(2, 4), 16)}`;
  const withIp: typeof globalThis.fetch = (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    request.headers.set('x-real-ip', realIp);
    return fetch(request);
  };

  let tokens: Tokens | null = null;
  let expired = 0;
  const auth = createAuthClient({
    baseUrl: baseUrl ?? '',
    getTokens: () => tokens,
    setTokens: (t) => {
      tokens = t;
    },
    onSessionExpired: () => {
      expired += 1;
    },
    fetch: withIp,
  });
  const client = auth.client;
  const email = `client_${randomUUID()}@example.invalid`;

  test('identify: an unknown address, then a known one', async () => {
    const before = await identify({ client, body: { identifier: email }, throwOnError: true });
    expect(schemas.zIdentifyResponse.parse(before.data).status).toBe('new_user');

    const res = await withIp(
      new Request(`${baseUrl}/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password: PASSWORD, name: 'Client Test' }),
      }),
    );
    expect(res.status).toBe(200);

    const after = await identify({ client, body: { identifier: email }, throwOnError: true });
    const parsed = schemas.zIdentifyResponse.parse(after.data);
    expect(parsed.status).toBe('existing_user');
    expect(parsed.methods).toContain('password');
  });

  test('sign in, read the profile, refresh, sign out', async () => {
    const signedIn = await login({ client, body: { email, password: PASSWORD }, throwOnError: true });
    const body = schemas.zLoginResponse.parse(signedIn.data);
    expect(body.access_token).toBeTruthy();
    expect(body.refresh_token).toBeTruthy();
    tokens = { accessToken: body.access_token!, refreshToken: body.refresh_token! };

    const profile = await getProfile({ client, throwOnError: true });
    expect(schemas.zProfileResponse.parse(profile.data).email).toBe(email);

    const before = tokens;
    const next = await auth.refresh();
    expect(next.refreshToken).not.toBe(before.refreshToken);
    expect(next.accessToken).not.toBe(before.accessToken);
    expect(tokens).toEqual(next);
    expect(
      schemas.zProfileResponse.parse((await getProfile({ client, throwOnError: true })).data).email,
    ).toBe(email);

    const out = await logout({
      client,
      body: { refresh_token: next.refreshToken },
      throwOnError: true,
    });
    expect(schemas.zLogoutResponse.parse(out.data).message).toBeTruthy();

    // The session is over: the refresh token is refused, in the one coded error shape.
    const error = await auth.refresh().catch((e) => e);
    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.status).toBe(401);
    expect(error.kind).toBe('coded');
    expect(typeof error.code).toBe('string');
    expect(expired).toBe(1);
  });

  test('a refused request arrives as a typed error', async () => {
    const error = await login({
      client,
      body: { email, password: 'not-the-password' },
      throwOnError: true,
    }).catch((e) => e);
    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.status).toBe(401);
    expect(error.kind).toBe('coded');
    expect(error.code).toBe('invalid_credentials');
    expect(typeof error.message).toBe('string');
  });

  // No SMS or mail provider runs locally (and nothing external is sent), so a code can never be
  // issued here. What these prove is the generated request bodies and the typed refusals.
  test('OTP: the request goes out, and every refusal is a typed error', async () => {
    const send = await otpSend({
      client,
      body: { identifier: '+919876500123' },
      throwOnError: true,
    }).catch((e) => e);
    expect(send).toBeInstanceOf(AuthApiError);
    expect(send.kind).toBe('coded');
    expect([400, 429, 503]).toContain(send.status);

    const verify = await otpVerify({
      client,
      body: { identifier: '+919876500123', code: '000000' },
      throwOnError: true,
    }).catch((e) => e);
    expect(verify).toBeInstanceOf(AuthApiError);
    expect([400, 401]).toContain(verify.status);

    const mail = await emailOtpVerify({
      client,
      body: { email, code: '000000' },
      throwOnError: true,
    }).catch((e) => e);
    expect(mail).toBeInstanceOf(AuthApiError);
    expect([400, 401, 404, 503]).toContain(mail.status);
  });
});
