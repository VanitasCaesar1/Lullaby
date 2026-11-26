import { describe, expect, test } from 'vitest';

import { AuthApiError } from '../../src';
import {
  PasskeyError,
  STEP_UP_HEADER,
  createMemoryTokenStore,
  createNativeAuth,
  createNativePasskeys,
} from '../../src/native';
import { fakePasskeys, fakeSecureStore, fakeServer, json, osError, tokenReply } from './fakes';

const BASE = 'https://auth.test';
const challenge = { publicKey: { challenge: 'Y2hhbGw', rpId: 'lullaby.test' } };
const signedIn = { access_token: 'a', refresh_token: 'r', token_type: 'Bearer', expires_in: 900, session_id: 's' };

function setup(routes: Parameters<typeof fakeServer>[0], passkeyBehaviour: Parameters<typeof fakePasskeys>[0] = {}, signedInBefore = false) {
  const server = fakeServer(routes);
  const store = createMemoryTokenStore(signedInBefore ? { accessToken: 'old', refreshToken: 'r1', expiresAt: Date.now() + 600_000 } : undefined);
  const auth = createNativeAuth({ baseUrl: BASE, store, fetch: server.fetch });
  const rn = fakePasskeys(passkeyBehaviour);
  const passkeys = createNativePasskeys({ auth, passkeys: rn, clientId: 'example-mobile', appSource: 'example-mobile' });
  return { server, store, auth, rn, passkeys };
}

describe('support', () => {
  test('isSupported is false when the module says so or throws', async () => {
    expect(await setup({}, { supported: false }).passkeys.isSupported()).toBe(false);
    const { auth } = setup({});
    const throwing = createNativePasskeys({
      auth,
      passkeys: { isSupported: () => { throw new Error('no native module'); }, get: async () => null, create: async () => null },
    });
    expect(await throwing.isSupported()).toBe(false);
  });

  test('sign-in on an unsupported device is a PasskeyError(unsupported) with no network call', async () => {
    const { server, passkeys } = setup({}, { supported: false });
    await expect(passkeys.signIn()).rejects.toMatchObject({ name: 'PasskeyError', code: 'unsupported' });
    expect(server.calls).toHaveLength(0);
  });
});

describe('passkey sign-in', () => {
  const routes = {
    'POST /login/passkey/start': { status: 200, body: { challenge, session_id: 'ps-1' } },
    'POST /login/passkey/finish': { status: 200, body: signedIn },
  };

  test('start, assertion, finish: stores the tokens and says signed_in', async () => {
    const { server, store, rn, passkeys } = setup(routes);
    const step = await passkeys.signIn({ identifier: ' asha@example.com ' });
    expect(step.status).toBe('signed_in');
    expect(await store.read()).toMatchObject({ accessToken: 'a', refreshToken: 'r', sessionId: 's' });
    expect(server.to('POST /login/passkey/start')[0]?.json).toEqual({ identifier: 'asha@example.com' });
    // the OS gets the options without the { publicKey } wrapper
    expect(rn.seen.get[0]).toEqual(challenge.publicKey);
    expect(server.to('POST /login/passkey/finish')[0]?.json).toEqual({
      credential: { id: 'cred-get', type: 'public-key' },
      session_id: 'ps-1',
      client_id: 'example-mobile',
      app_source: 'example-mobile',
    });
  });

  test('with no identifier the challenge is discoverable', async () => {
    const { server, passkeys } = setup(routes);
    await passkeys.signIn();
    expect(server.to('POST /login/passkey/start')[0]?.json).toEqual({});
  });

  test('the person backing out of the system sheet is "cancelled" and nothing is finished or stored', async () => {
    for (const thrown of [osError('NotAllowedError'), osError('UserCancelled', 'The user cancelled'), osError('Error', 'ASAuthorizationError 1001 canceled')]) {
      const { server, store, passkeys } = setup(routes, { get: () => { throw thrown; } });
      const error = await passkeys.signIn().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(PasskeyError);
      expect((error as PasskeyError).code).toBe('cancelled');
      expect(server.count('POST /login/passkey/finish')).toBe(0);
      expect(await store.read()).toBeNull();
    }
  });

  test('a null credential is a cancel', async () => {
    const { passkeys } = setup(routes, { get: () => null });
    await expect(passkeys.signIn()).rejects.toMatchObject({ code: 'cancelled' });
  });

  test('no passkey for this account on this phone is "no_credentials", not a cancel', async () => {
    for (const thrown of [osError('NoCredentialException'), osError('NoCredentials'), osError('Error', 'No credentials available for this request')]) {
      const { passkeys } = setup(routes, { get: () => { throw thrown; } });
      await expect(passkeys.signIn()).rejects.toMatchObject({ name: 'PasskeyError', code: 'no_credentials' });
    }
  });

  test('another native failure is "failed" and keeps the cause', async () => {
    const cause = osError('SomethingElse', 'boom');
    const { passkeys } = setup(routes, { get: () => { throw cause; } });
    const error = (await passkeys.signIn().catch((e: unknown) => e)) as PasskeyError;
    expect(error.code).toBe('failed');
    expect(error.cause).toBe(cause);
  });

  test('a server refusal stays an AuthApiError, not a PasskeyError', async () => {
    const { passkeys } = setup({
      'POST /login/passkey/start': { status: 200, body: { challenge, session_id: 'ps-1' } },
      'POST /login/passkey/finish': { status: 401, body: { error: 'Passkey verification failed' } },
    });
    await expect(passkeys.signIn()).rejects.toBeInstanceOf(AuthApiError);
  });

  test('a finish answer with no tokens and no challenge is refused', async () => {
    const { store, passkeys } = setup({
      'POST /login/passkey/start': { status: 200, body: { challenge, session_id: 'ps-1' } },
      'POST /login/passkey/finish': { status: 200, body: { access_token: 'only-half' } },
    });
    await expect(passkeys.signIn()).rejects.toThrow(/incomplete/i);
    expect(await store.read()).toBeNull();
  });
});

describe('second factor after a passkey (or any first factor)', () => {
  const mfaAnswer = { requires_mfa: true, mfa_token: 'MFA-SECRET', mfa_methods: ['totp', 'backup', 'passkey'] };
  const routes = {
    'POST /login/passkey/start': { status: 200, body: { challenge, session_id: 'ps-1' } },
    'POST /login/passkey/finish': { status: 200, body: mfaAnswer },
    'POST /login/mfa': { status: 200, body: signedIn },
    'POST /login/mfa/passkey/start': { status: 200, body: { challenge, session_id: 'ps-2' } },
    'POST /login/mfa/passkey/finish': { status: 200, body: signedIn },
  };

  test('the continuation lists the methods, holds the token in memory only, and stores no tokens yet', async () => {
    const secureStore = fakeSecureStore();
    const { store, passkeys } = setup(routes);
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error(`expected mfa_required, got ${step.status}`);
    expect(step.mfa.methods).toEqual(['totp', 'backup', 'passkey']);
    expect(await store.read()).toBeNull();
    expect(secureStore.log).toHaveLength(0);
    // the token is not reachable by serialising, logging or enumerating the object
    expect(JSON.stringify(step)).not.toContain('MFA-SECRET');
    expect(JSON.stringify(step.mfa)).not.toContain('MFA-SECRET');
    expect(Object.values(step.mfa).some((v) => v === 'MFA-SECRET')).toBe(false);
    expect(String(step.mfa)).not.toContain('MFA-SECRET');
  });

  test('verify with an authenticator code finishes the sign-in and stores the tokens', async () => {
    const { server, store, passkeys } = setup(routes);
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error('expected mfa_required');
    const done = await step.mfa.verify({ method: 'totp', code: '123456' });
    expect(done.status).toBe('signed_in');
    expect(server.to('POST /login/mfa')[0]?.json).toMatchObject({ mfa_token: 'MFA-SECRET', code: '123456', method: 'totp', client_id: 'example-mobile' });
    expect(await store.read()).toMatchObject({ refreshToken: 'r' });
  });

  test('verify with a passkey runs the MFA challenge and finishes', async () => {
    const { server, store, rn, passkeys } = setup(routes);
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error('expected mfa_required');
    const done = await passkeys.verifyMfa(step.mfa);
    expect(done.status).toBe('signed_in');
    expect(server.to('POST /login/mfa/passkey/start')[0]?.json).toEqual({ mfa_token: 'MFA-SECRET' });
    expect(server.to('POST /login/mfa/passkey/finish')[0]?.json).toMatchObject({ mfa_token: 'MFA-SECRET', session_id: 'ps-2', credential: { id: 'cred-get' } });
    expect(rn.seen.get).toHaveLength(2);
    expect(await store.read()).toMatchObject({ refreshToken: 'r' });
  });

  test('a cancelled MFA passkey leaves the step open to try another method', async () => {
    const { auth, passkeys } = setup(routes);
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error('expected mfa_required');
    const cancelling = createNativePasskeys({ auth, passkeys: fakePasskeys({ get: () => { throw osError('NotAllowedError'); } }) });
    await expect(cancelling.verifyMfa(step.mfa)).rejects.toMatchObject({ code: 'cancelled' });
    const done = await step.mfa.verify({ method: 'backup', code: 'abcd-efgh' });
    expect(done.status).toBe('signed_in');
  });

  test('discard ends the step: the token is gone and further use is refused', async () => {
    const { server, passkeys } = setup(routes);
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error('expected mfa_required');
    step.mfa.discard();
    await expect(step.mfa.verify({ method: 'totp', code: '1' })).rejects.toThrow(/ended/i);
    expect(server.count('POST /login/mfa')).toBe(0);
  });

  test('a finished step cannot be used again', async () => {
    const { server, passkeys } = setup(routes);
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error('expected mfa_required');
    await step.mfa.verify({ method: 'totp', code: '123456' });
    await expect(step.mfa.verify({ method: 'totp', code: '123456' })).rejects.toThrow(/ended/i);
    expect(server.count('POST /login/mfa')).toBe(1);
  });

  test('a wrong code is an AuthApiError and the step stays open for another try', async () => {
    let n = 0;
    const { passkeys } = setup({
      ...routes,
      'POST /login/mfa': () => (++n === 1 ? json(401, { error: 'Invalid code' }) : json(200, signedIn)),
    });
    const step = await passkeys.signIn();
    if (step.status !== 'mfa_required') throw new Error('expected mfa_required');
    await expect(step.mfa.verify({ method: 'totp', code: '000000' })).rejects.toBeInstanceOf(AuthApiError);
    expect((await step.mfa.verify({ method: 'totp', code: '123456' })).status).toBe('signed_in');
  });

  test('an account that must have a second factor and has none says so, with no token to hold', async () => {
    const { passkeys } = setup({
      ...routes,
      'POST /login/passkey/finish': { status: 200, body: { requires_mfa: true, enrollment_required: true, mfa_methods: [] } },
    });
    expect((await passkeys.signIn()).status).toBe('mfa_enrollment_required');
  });

  test('a password change owed after sign-in is a continuation that also keeps its token in memory', async () => {
    const { server, passkeys } = setup({
      ...routes,
      'POST /login/passkey/finish': { status: 200, body: { password_change_required: true, password_change_token: 'PW-SECRET' } },
      'POST /login/password-change': { status: 200, body: { message: 'ok' } },
    });
    const step = await passkeys.signIn();
    if (step.status !== 'password_change_required') throw new Error(`expected password_change_required, got ${step.status}`);
    expect(JSON.stringify(step)).not.toContain('PW-SECRET');
    await step.passwordChange.complete('A-new-Password-91!');
    expect(server.to('POST /login/password-change')[0]?.json).toMatchObject({ password_change_token: 'PW-SECRET', new_password: 'A-new-Password-91!' });
  });
});

describe('registering a passkey', () => {
  const start = { status: 200, body: { challenge, session_id: 'reg-1' } };
  const finish = { status: 200, body: { id: 'pk-1', name: 'Pixel', created_at: 1 } };

  test('start, create, finish with the device name', async () => {
    const { server, rn, passkeys } = setup({ 'POST /2fa/passkey/register/start': start, 'POST /2fa/passkey/register/finish': finish }, {}, true);
    const info = await passkeys.register({ name: '  Pixel  ' });
    expect(info).toMatchObject({ id: 'pk-1' });
    expect(rn.seen.create[0]).toEqual(challenge.publicKey);
    expect(server.to('POST /2fa/passkey/register/finish')[0]?.json).toEqual({ session_id: 'reg-1', name: 'Pixel', credential: { id: 'cred-new', type: 'public-key' } });
    expect(server.to('POST /2fa/passkey/register/start')[0]?.headers.has(STEP_UP_HEADER)).toBe(false);
  });

  test('when Lullaby asks for a factor_enrol proof, the app mints it and the start is retried once with it', async () => {
    const { server, passkeys } = setup(
      {
        'POST /2fa/passkey/register/start': (call) =>
          call.headers.get(STEP_UP_HEADER) === 'PROOF-1' ? json(200, start.body) : json(403, { error: 'step_up_required', message: 'Confirm it is you', purpose: 'factor_enrol' }),
        'POST /2fa/passkey/register/finish': finish,
      },
      {},
      true,
    );
    const asked: string[] = [];
    await passkeys.register({ name: 'Pixel', stepUp: async (purpose) => { asked.push(purpose); return 'PROOF-1'; } });
    expect(asked).toEqual(['factor_enrol']);
    expect(server.to('POST /2fa/passkey/register/start').map((c) => c.headers.get(STEP_UP_HEADER))).toEqual([null, 'PROOF-1']);
  });

  test('without a step-up callback the 403 comes back as it is', async () => {
    const { passkeys } = setup(
      { 'POST /2fa/passkey/register/start': { status: 403, body: { error: 'step_up_required', message: 'm', purpose: 'factor_enrol' } } },
      {},
      true,
    );
    await expect(passkeys.register({ name: 'Pixel' })).rejects.toMatchObject({ status: 403, code: 'step_up_required' });
  });

  test('cancelled in the system sheet is "cancelled"; a passkey already on the phone is "already_registered"', async () => {
    const routes = { 'POST /2fa/passkey/register/start': start, 'POST /2fa/passkey/register/finish': finish };
    await expect(setup(routes, { create: () => { throw osError('NotAllowedError'); } }, true).passkeys.register({ name: 'P' })).rejects.toMatchObject({ code: 'cancelled' });
    await expect(setup(routes, { create: () => null }, true).passkeys.register({ name: 'P' })).rejects.toMatchObject({ code: 'cancelled' });
    await expect(setup(routes, { create: () => { throw osError('InvalidStateError'); } }, true).passkeys.register({ name: 'P' })).rejects.toMatchObject({ code: 'already_registered' });
  });

  test('a blank name becomes "This device"', async () => {
    const { server, passkeys } = setup({ 'POST /2fa/passkey/register/start': start, 'POST /2fa/passkey/register/finish': finish }, {}, true);
    await passkeys.register({ name: '   ' });
    expect((server.to('POST /2fa/passkey/register/finish')[0]?.json as { name: string }).name).toBe('This device');
  });
});

describe('minting a step-up proof', () => {
  test('with an authenticator code', async () => {
    const { server, passkeys } = setup({ 'POST /account/step-up': { status: 201, body: { proof_token: 'P', purpose: 'passkey_delete', expires_in: 300 } } }, {}, true);
    const proof = await passkeys.mintStepUpProof('passkey_delete', { method: 'totp', code: '123456' });
    expect(proof).toMatchObject({ token: 'P', purpose: 'passkey_delete' });
    expect(proof.expiresAt).toBeGreaterThan(Date.now());
    expect(server.to('POST /account/step-up')[0]?.json).toEqual({ purpose: 'passkey_delete', method: 'totp', code: '123456' });
  });

  test('with a passkey: challenge, assertion, proof', async () => {
    const { server, rn, passkeys } = setup(
      {
        'POST /account/step-up/passkey/start': { status: 200, body: { challenge, challenge_id: 'ch-1' } },
        'POST /account/step-up': { status: 201, body: { proof_token: 'P2', purpose: 'mfa_disable', expires_in: 300 } },
      },
      {},
      true,
    );
    const proof = await passkeys.mintStepUpProof('mfa_disable', { method: 'passkey' });
    expect(proof.token).toBe('P2');
    expect(rn.seen.get[0]).toEqual(challenge.publicKey);
    expect(server.to('POST /account/step-up')[0]?.json).toEqual({ purpose: 'mfa_disable', method: 'passkey', challenge_id: 'ch-1', credential: { id: 'cred-get', type: 'public-key' } });
  });

  test('a cancelled passkey step-up is a cancel, and mints nothing', async () => {
    const { server, passkeys } = setup({ 'POST /account/step-up/passkey/start': { status: 200, body: { challenge, challenge_id: 'ch-1' } } }, { get: () => { throw osError('NotAllowedError'); } }, true);
    await expect(passkeys.mintStepUpProof('mfa_disable', { method: 'passkey' })).rejects.toMatchObject({ code: 'cancelled' });
    expect(server.count('POST /account/step-up')).toBe(0);
  });

  test('with a code sent to the phone or email: send, then mint with its request id', async () => {
    const { server, passkeys } = setup(
      {
        'POST /account/step-up/otp': { status: 200, body: { channel: 'sms', destination_hint: '••••3210', message: 'sent', request_id: 'rq-1' } },
        'POST /account/step-up': { status: 201, body: { proof_token: 'P3', purpose: 'phone_change', expires_in: 300 } },
      },
      {},
      true,
    );
    const sent = await passkeys.sendStepUpCode();
    expect(sent).toEqual({ requestId: 'rq-1', channel: 'sms', destinationHint: '••••3210' });
    await passkeys.mintStepUpProof('phone_change', { method: 'otp', code: '654321', requestId: sent.requestId });
    expect(server.to('POST /account/step-up')[0]?.json).toEqual({ purpose: 'phone_change', method: 'otp', otp: '654321', request_id: 'rq-1' });
  });

  test('a totp step-up needs a code', async () => {
    const { server, passkeys } = setup({}, {}, true);
    await expect(passkeys.mintStepUpProof('mfa_disable', { method: 'totp' })).rejects.toThrow(/code/i);
    expect(server.calls).toHaveLength(0);
  });

  test('a wrong code is the server\'s 401 as an AuthApiError (the person is still signed in)', async () => {
    const { passkeys } = setup({ 'POST /account/step-up': { status: 401, body: { error: 'Invalid code' } } }, {}, true);
    const error = (await passkeys.mintStepUpProof('mfa_disable', { method: 'totp', code: '000000' }).catch((e: unknown) => e)) as AuthApiError;
    expect(error).toBeInstanceOf(AuthApiError);
    expect(error.status).toBe(401);
  });
});

describe('token refresh is not needed to mint (the bearer is the session)', () => {
  test('refresh still works under the passkey adapter\'s client', async () => {
    const { auth, server } = setup({ 'POST /refresh': () => tokenReply('fresh', 'r2') }, {}, true);
    await auth.refresh();
    expect(server.count('POST /refresh')).toBe(1);
  });
});
