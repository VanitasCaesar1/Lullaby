import { afterEach, describe, expect, test, vi } from 'vitest';

import { createPasskeyClient, PasskeyError } from '../../src/web';

const bytes = (...values: number[]) => new Uint8Array(values).buffer;
const b64 = (...values: number[]) => Buffer.from(values).toString('base64url');

afterEach(() => vi.unstubAllGlobals());

function browser(options: { create?: unknown; get?: unknown; toJSON?: boolean; supported?: boolean } = {}) {
  const credentials = {
    create: vi.fn(async () => options.create ?? null),
    get: vi.fn(async () => options.get ?? null),
  };
  vi.stubGlobal('navigator', { credentials });
  if (options.supported !== false) vi.stubGlobal('PublicKeyCredential', class {});
  return credentials;
}

function api(answers: Record<string, { status?: number; body?: unknown }>) {
  const calls: Array<{ url: string; method: string; headers: Record<string, string>; body: any }> = []; // eslint-disable-line @typescript-eslint/no-explicit-any
  const fetch = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET', headers: Object.fromEntries(new Headers(init?.headers)), body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const answer = answers[String(url)] ?? { status: 404, body: { error: 'no route' } };
    return new Response(JSON.stringify(answer.body ?? {}), { status: answer.status ?? 200, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof globalThis.fetch;
  return { fetch, calls };
}

const assertion = (extra: object = {}) => ({
  id: 'cred-1',
  rawId: bytes(1, 2, 3),
  type: 'public-key',
  response: { authenticatorData: bytes(4), clientDataJSON: bytes(5), signature: bytes(6), userHandle: bytes(7) },
  ...extra,
});
const attestation = () => ({
  id: 'cred-2',
  rawId: bytes(9),
  type: 'public-key',
  response: { attestationObject: bytes(8), clientDataJSON: bytes(5) },
});

describe('support', () => {
  test('is false without WebAuthn, true with it', () => {
    vi.stubGlobal('navigator', {});
    expect(createPasskeyClient().isSupported()).toBe(false);
    browser();
    expect(createPasskeyClient().isSupported()).toBe(true);
  });

  test('signIn without support is a PasskeyError "unsupported" and calls nothing', async () => {
    browser({ supported: false });
    vi.stubGlobal('PublicKeyCredential', undefined);
    const { fetch, calls } = api({});
    await expect(createPasskeyClient({ fetch }).signIn()).rejects.toMatchObject({ name: 'PasskeyError', code: 'unsupported' });
    expect(calls).toHaveLength(0);
  });
});

describe('signing in', () => {
  const start = { body: { session_id: 'ws-1', challenge: { publicKey: { challenge: b64(1, 2), allowCredentials: [{ id: b64(3), type: 'public-key' }], rpId: 'lullaby.test', timeout: 60000 } } } };

  test('asks the app for a challenge, decodes it for the browser, and sends the answer back as base64url', async () => {
    const credentials = browser({ get: assertion() });
    const { fetch, calls } = api({ '/api/auth/passkey/start': start, '/api/auth/passkey/finish': { body: { ok: true } } });
    const out = await createPasskeyClient({ fetch }).signIn({ identifier: 'asha@example.com' });
    expect(out).toEqual({ ok: true });
    expect(calls[0]).toMatchObject({ url: '/api/auth/passkey/start', method: 'POST', body: { identifier: 'asha@example.com' } });
    expect(calls[0]!.headers['content-type']).toBe('application/json');
    const publicKey = (credentials.get.mock.calls[0] as any)[0].publicKey; // eslint-disable-line @typescript-eslint/no-explicit-any
    expect(new Uint8Array(publicKey.challenge)).toEqual(new Uint8Array([1, 2]));
    expect(new Uint8Array(publicKey.allowCredentials[0].id)).toEqual(new Uint8Array([3]));
    expect(publicKey.rpId).toBe('lullaby.test');
    expect(calls[1]!.body).toEqual({
      session_id: 'ws-1',
      credential: { id: 'cred-1', rawId: b64(1, 2, 3), type: 'public-key', response: { authenticatorData: b64(4), clientDataJSON: b64(5), signature: b64(6), userHandle: b64(7) } },
    });
  });

  test('uses the browser\'s own toJSON when it has one', async () => {
    browser({ get: assertion({ toJSON: () => ({ id: 'from-json' }) }) });
    const { fetch, calls } = api({ '/api/auth/passkey/start': start, '/api/auth/passkey/finish': { body: { ok: true } } });
    await createPasskeyClient({ fetch }).signIn();
    expect(calls[1]!.body.credential).toEqual({ id: 'from-json' });
  });

  test('hands back a "needs an authenticator code" answer as it came', async () => {
    browser({ get: assertion() });
    const mfa = { ok: false, requires_mfa: true, mfa_token: 'm', mfa_methods: ['totp'] };
    const { fetch } = api({ '/api/auth/passkey/start': start, '/api/auth/passkey/finish': { body: mfa } });
    expect(await createPasskeyClient({ fetch }).signIn()).toEqual(mfa);
  });

  test('the person closing the prompt is "cancelled", and the finish call is never made', async () => {
    const credentials = browser();
    credentials.get.mockRejectedValue(Object.assign(new Error('x'), { name: 'NotAllowedError' }));
    const { fetch, calls } = api({ '/api/auth/passkey/start': start });
    await expect(createPasskeyClient({ fetch }).signIn()).rejects.toMatchObject({ code: 'cancelled' });
    expect(calls).toHaveLength(1);
  });

  test('a browser that returns nothing is "cancelled" too', async () => {
    browser({ get: null });
    const { fetch } = api({ '/api/auth/passkey/start': start });
    await expect(createPasskeyClient({ fetch }).signIn()).rejects.toMatchObject({ code: 'cancelled' });
  });

  test('a refusal from the app is a PasskeyError "server" carrying status, code and the sentence', async () => {
    browser({ get: assertion() });
    const { fetch } = api({
      '/api/auth/passkey/start': start,
      '/api/auth/passkey/finish': { status: 401, body: { error: 'That passkey did not work.', code: 'passkey_failed' } },
    });
    const error = await createPasskeyClient({ fetch }).signIn().catch((e) => e);
    expect(error).toBeInstanceOf(PasskeyError);
    expect(error).toMatchObject({ code: 'server', status: 401, serverCode: 'passkey_failed', message: 'That passkey did not work.' });
  });

  test('the base path is the app\'s to set', async () => {
    browser({ get: assertion() });
    const { fetch, calls } = api({ '/login/pk/start': start, '/login/pk/finish': { body: { ok: true } } });
    await createPasskeyClient({ fetch, loginPath: '/login/pk' }).signIn();
    expect(calls.map((c) => c.url)).toEqual(['/login/pk/start', '/login/pk/finish']);
  });
});

describe('adding a passkey to the signed-in account', () => {
  const start = {
    body: {
      session_id: 'ws-2',
      challenge: { publicKey: { challenge: b64(1), user: { id: b64(2), name: 'asha', displayName: 'Asha' }, excludeCredentials: [{ id: b64(3), type: 'public-key' }], rp: { name: 'Lullaby' } } },
    },
  };

  test('creates it with the step-up proof on the start call, then finishes with a name', async () => {
    const credentials = browser({ create: attestation() });
    const { fetch, calls } = api({
      '/api/auth/security/passkeys/register/start': start,
      '/api/auth/security/passkeys/register/finish': { body: { id: 'p-2', name: 'My laptop' } },
    });
    const out = await createPasskeyClient({ fetch }).register({ name: 'My laptop', stepUpProof: 'spt_abc' });
    expect(out).toEqual({ id: 'p-2', name: 'My laptop' });
    expect(calls[0]!.headers['x-lullaby-step-up']).toBe('spt_abc');
    const publicKey = (credentials.create.mock.calls[0] as any)[0].publicKey; // eslint-disable-line @typescript-eslint/no-explicit-any
    expect(new Uint8Array(publicKey.user.id)).toEqual(new Uint8Array([2]));
    expect(new Uint8Array(publicKey.excludeCredentials[0].id)).toEqual(new Uint8Array([3]));
    expect(calls[1]!.body).toEqual({
      session_id: 'ws-2',
      name: 'My laptop',
      credential: { id: 'cred-2', rawId: b64(9), type: 'public-key', response: { attestationObject: b64(8), clientDataJSON: b64(5) } },
    });
  });

  test('no proof header when there is none', async () => {
    browser({ create: attestation() });
    const { fetch, calls } = api({ '/api/auth/security/passkeys/register/start': start, '/api/auth/security/passkeys/register/finish': { body: {} } });
    await createPasskeyClient({ fetch }).register({ name: 'x' });
    expect(calls[0]!.headers['x-lullaby-step-up']).toBeUndefined();
  });

  test('a step-up requirement comes through as a code the screen can act on', async () => {
    browser({ create: attestation() });
    const { fetch } = api({ '/api/auth/security/passkeys/register/start': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required' } } });
    await expect(createPasskeyClient({ fetch }).register({ name: 'x' })).rejects.toMatchObject({ code: 'server', serverCode: 'step_up_required', status: 403 });
  });

  test('and the purpose the server named with it', async () => {
    browser({ create: attestation() });
    const { fetch } = api({ '/api/auth/security/passkeys/register/start': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose: 'factor_enrol' } } });
    await expect(createPasskeyClient({ fetch }).register({ name: 'x' })).rejects.toMatchObject({ serverCode: 'step_up_required', purpose: 'factor_enrol' });
  });

  test('a passkey this device already holds is "already_registered"', async () => {
    const credentials = browser();
    credentials.create.mockRejectedValue(Object.assign(new Error('x'), { name: 'InvalidStateError' }));
    const { fetch } = api({ '/api/auth/security/passkeys/register/start': start });
    await expect(createPasskeyClient({ fetch }).register({ name: 'x' })).rejects.toMatchObject({ code: 'already_registered' });
  });
});

describe('proving it is you (step-up) with a passkey', () => {
  test('gets the challenge, asks the browser, and returns the proof', async () => {
    browser({ get: assertion() });
    const { fetch, calls } = api({
      '/api/auth/security/step-up/passkey/start': { body: { challenge_id: 'ch-1', challenge: { publicKey: { challenge: b64(1) } } } },
      '/api/auth/security/step-up': { body: { proof: 'spt_x', expires_in: 300, purpose: 'factor_enrol' } },
    });
    const out = await createPasskeyClient({ fetch }).stepUp({ purpose: 'factor_enrol' });
    expect(out).toEqual({ proof: 'spt_x', expires_in: 300, purpose: 'factor_enrol' });
    expect(calls[1]!.body).toMatchObject({ purpose: 'factor_enrol', method: 'passkey', challenge_id: 'ch-1' });
    expect(calls[1]!.body.credential.id).toBe('cred-1');
  });
});


describe('finishing a sign-in that owes a code or a new password', () => {
  test('completeMfa posts the code (never a token: the server holds it) and returns the answer', async () => {
    const { fetch, calls } = api({ '/api/auth/passkey/mfa': { body: { ok: true, user: { id: 'u' } } } });
    const out = await createPasskeyClient({ fetch }).completeMfa({ code: '123456', method: 'totp', trustDevice: true });
    expect(out).toEqual({ ok: true, user: { id: 'u' } });
    expect(calls[0]).toMatchObject({ url: '/api/auth/passkey/mfa', method: 'POST', body: { code: '123456', method: 'totp', trust_device: true } });
  });

  test('completePasswordChange posts the new password', async () => {
    const { fetch, calls } = api({ '/api/auth/passkey/password-change': { body: { ok: true, requires_sign_in: true } } });
    expect(await createPasskeyClient({ fetch }).completePasswordChange({ newPassword: 'Correct-horse-9' })).toEqual({ ok: true, requires_sign_in: true });
    expect(calls[0]!.body).toEqual({ new_password: 'Correct-horse-9' });
  });

  test('a refused code is a PasskeyError "server" with the code the screen branches on', async () => {
    const { fetch } = api({ '/api/auth/passkey/mfa': { status: 400, body: { error: 'That code is not right.', code: 'wrong_code' } } });
    await expect(createPasskeyClient({ fetch }).completeMfa({ code: '1' })).rejects.toMatchObject({ name: 'PasskeyError', code: 'server', serverCode: 'wrong_code', status: 400 });
  });
});
