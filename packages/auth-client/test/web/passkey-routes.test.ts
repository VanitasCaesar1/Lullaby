import { describe, expect, test, vi } from 'vitest';

import { createPasskeyLoginRoutes, createSealer, createWebSession } from '../../src/web';
import { fakeId, ID_URL, jwt, SECRET, type Answer, type Answerer } from './fake-id';

const T0 = Date.parse('2027-02-01T09:00:00Z');
const ACCESS = jwt({ sub: 'u-1', name: 'Asha' });

type Routes = Record<string, Answerer | Answer>;

function setup(routes: Routes = {}, routeOptions: Record<string, unknown> = {}, sessionOptions: Record<string, unknown> = {}) {
  const id = fakeId(routes);
  const clock = { now: T0 };
  const session = createWebSession({
    secret: SECRET,
    cookieName: 'treato_test_session',
    secure: false,
    auth: { baseUrl: ID_URL, clientId: 'test-app', clientSecret: 'shh', fetch: id.fetch },
    now: () => clock.now,
    legacyStartedAt: T0,
    ...sessionOptions,
  });
  const routesObj = createPasskeyLoginRoutes({ session, clientId: 'test-app', ...routeOptions });
  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    routesObj.handle(
      new Request(`http://app.test/api/auth/passkey${path}`, {
        method: 'POST',
        headers: { origin: 'http://app.test', 'content-type': 'application/json', ...headers },
        body: JSON.stringify(body),
      }),
    );
  return { id, session, clock, routes: routesObj, post };
}

const tokens = { access_token: ACCESS, refresh_token: 'r-secret', expires_in: 900, session_id: 's-1', token_type: 'Bearer' };
const json = async (res: Response) => res.json() as Promise<any>; // eslint-disable-line @typescript-eslint/no-explicit-any

describe('passkey sign-in start', () => {
  test('asks Treato ID for a challenge and hands it to the browser', async () => {
    const { post, id } = setup({ 'POST /login/passkey/start': { status: 200, body: { challenge: { publicKey: { challenge: 'abc' } }, session_id: 'ws-1' } } });
    const res = await post('/start', { identifier: 'asha@example.com' });
    expect(await json(res)).toEqual({ challenge: { publicKey: { challenge: 'abc' } }, session_id: 'ws-1' });
    expect(id.calls[0]!.body).toMatchObject({ identifier: 'asha@example.com', supports: ['mfa'] });
  });

  test('with no identifier it asks for a discoverable-credential challenge', async () => {
    const { post, id } = setup({ 'POST /login/passkey/start': { status: 200, body: { challenge: {}, session_id: 'ws-1' } } });
    await post('/start', {});
    expect(id.calls[0]!.body.identifier).toBeUndefined();
  });

  test('the visitor headers the app computes go on the call', async () => {
    const { post, id } = setup(
      { 'POST /login/passkey/start': { status: 200, body: { challenge: {}, session_id: 'ws-1' } } },
      { requestHeaders: (request: Request) => ({ 'x-treato-end-user-ip': request.headers.get('x-real-ip') ?? '' }) },
    );
    await post('/start', {}, { 'x-real-ip': '203.0.113.9' });
    expect(id.calls[0]!.headers['x-treato-end-user-ip']).toBe('203.0.113.9');
  });
});

describe('passkey sign-in finish', () => {
  test('writes the session cookie and tells the page it worked, with no token in the body', async () => {
    const { post, id, session } = setup({ 'POST /login/passkey/finish': { status: 200, body: tokens } });
    const res = await post('/finish', { session_id: 'ws-1', credential: { id: 'c' } });
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body).toMatchObject({ ok: true });
    expect(JSON.stringify(body)).not.toContain('r-secret');
    expect(JSON.stringify(body)).not.toContain(ACCESS);
    expect(id.calls[0]!.body).toMatchObject({ client_id: 'test-app', session_id: 'ws-1', credential: { id: 'c' } });
    const set = res.headers.getSetCookie();
    expect(set).toHaveLength(1);
    const sealed = await session.unseal(set[0]!.split(';')[0]!.split('=').slice(1).join('='));
    expect(sealed).toMatchObject({ access_token: ACCESS, refresh_token: 'r-secret', user: { id: 'u-1', name: 'Asha' } });
  });

  test('the app builds the user stub and can refuse the sign-in (a seat check); a refusal revokes the session at Treato ID', async () => {
    const accept = vi.fn(async () => ({ ok: false as const, status: 403, error: 'This login has no seat here.', code: 'no_seat' }));
    const { post, id } = setup(
      { 'POST /login/passkey/finish': { status: 200, body: tokens }, 'POST /token/revoke': { status: 200 } },
      { accept },
    );
    const res = await post('/finish', { session_id: 'ws-1', credential: { id: 'c' } });
    expect(res.status).toBe(403);
    expect(await json(res)).toEqual({ error: 'This login has no seat here.', code: 'no_seat' });
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(id.callsTo('POST /token/revoke')[0]!.body).toMatchObject({ token: 'r-secret', token_type_hint: 'refresh_token' });
    expect(accept).toHaveBeenCalledWith(expect.objectContaining({ access_token: ACCESS, refresh_token: 'r-secret' }));
  });

  test('user() shapes what the cookie holds', async () => {
    const { post, session } = setup({ 'POST /login/passkey/finish': { status: 200, body: tokens } }, { user: (t: { access_token: string }) => ({ id: 'custom', hasToken: !!t.access_token }) });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    const sealed = await session.unseal(res.headers.getSetCookie()[0]!.split(';')[0]!.split('=').slice(1).join('='));
    expect(sealed.user).toEqual({ id: 'custom', hasToken: true });
  });

  test('a refused passkey keeps Treato ID\'s status and says one plain sentence', async () => {
    const { post } = setup({ 'POST /login/passkey/finish': { status: 401, body: { error: 'Authentication failed' } } });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    expect(res.status).toBe(401);
    expect(typeof (await json(res)).error).toBe('string');
    expect(res.headers.getSetCookie()).toEqual([]);
  });

  test('needs a session id and a credential', async () => {
    const { post, id } = setup();
    expect((await post('/finish', { credential: {} })).status).toBe(400);
    expect((await post('/finish', { session_id: 'x' })).status).toBe(400);
    expect(id.calls).toHaveLength(0);
  });
});

describe('the guard applies here too', () => {
  test('a sign-in started from another site never reaches Treato ID (login CSRF)', async () => {
    const { post, id } = setup();
    const res = await post('/finish', { session_id: 'x', credential: {} }, { origin: 'https://evil.example' });
    expect(res.status).toBe(403);
    expect(id.calls).toHaveLength(0);
  });

  test('unknown paths are 404, wrong methods 405', async () => {
    const { routes } = setup();
    expect((await routes.handle(new Request('http://app.test/api/auth/passkey/nope', { method: 'POST' }))).status).toBe(404);
    expect((await routes.handle(new Request('http://app.test/api/auth/passkey/start', { method: 'GET' }))).status).toBe(405);
  });
});

// ── M1: the challenge tokens stay on the server ─────────────────────────────────────────────────────────────────

const cookieValue = (setCookie: string) => setCookie.split(';')[0]!.split('=').slice(1).join('=');
const cookieNamed = (res: Response, name: string) => res.headers.getSetCookie().find((c) => c.startsWith(`${name}=`));
const MFA_COOKIE = 'treato_passkey_mfa';
const mfaChallenge = { requires_mfa: true, mfa_token: 'mfa-secret-1', mfa_methods: ['totp', 'backup'], mfa_prompt: 'Enter the code from your app.', reason: 'new_country', access_token: null, refresh_token: null };
const mfaCookieHeader = async (value: Record<string, unknown>) => `${MFA_COOKIE}=${await createSealer({ secret: SECRET }).for('passkey-mfa').seal(value)}`;

describe('a second factor owed after the passkey (M1)', () => {
  test('the page gets only what it shows: no token of any kind in the body', async () => {
    const { post } = setup({ 'POST /login/passkey/finish': { status: 200, body: mfaChallenge } });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body).toEqual({ ok: false, requires_mfa: true, mfa_methods: ['totp', 'backup'], mfa_prompt: 'Enter the code from your app.', reason: 'new_country' });
    expect(JSON.stringify(body)).not.toContain('mfa-secret-1');
    expect(res.headers.getSetCookie().join('\n')).not.toContain('mfa-secret-1');
  });

  test('the token waits in a sealed, httpOnly, SameSite=Lax cookie that lives five minutes, and is no session', async () => {
    const { post, session } = setup({ 'POST /login/passkey/finish': { status: 200, body: mfaChallenge } });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    const set = res.headers.getSetCookie();
    expect(set).toHaveLength(1);
    expect(set[0]).toMatch(/^treato_passkey_mfa=[A-Za-z0-9_-]+; HttpOnly; SameSite=Lax; Path=\/api\/auth\/passkey; Max-Age=300$/);
    const sealed = await createSealer({ secret: SECRET }).for('passkey-mfa').unseal<Record<string, unknown>>(cookieValue(set[0]!));
    expect(sealed).toMatchObject({ mfa_token: 'mfa-secret-1' });
    // not readable as a session cookie, and no session cookie was written
    await expect(session.unseal(cookieValue(set[0]!))).rejects.toThrow();
    expect(cookieNamed(res, 'treato_test_session')).toBeUndefined();
  });

  test('in production the cookie is __Host- prefixed (Secure, Path=/, no Domain)', async () => {
    const { post } = setup({ 'POST /login/passkey/finish': { status: 200, body: mfaChallenge } }, {}, { secure: true, hostPrefixSince: T0 });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    const set = res.headers.getSetCookie();
    expect(set[0]).toMatch(/^__Host-treato_passkey_mfa=[A-Za-z0-9_-]+; HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=300$/);
    expect(set[0]).not.toMatch(/Domain=/i);
  });

  test('a password change owed (after the passkey) says so without the token', async () => {
    const { post, session } = setup({ 'POST /login/passkey/finish': { status: 200, body: { password_change_required: true, password_change_token: 'pwc-secret-1', access_token: null } } });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    const body = await json(res);
    expect(body).toEqual({ ok: false, password_change_required: true });
    expect(JSON.stringify(body)).not.toContain('pwc-secret-1');
    const sealed = await createSealer({ secret: SECRET }).for('passkey-mfa').unseal<Record<string, unknown>>(cookieValue(cookieNamed(res, MFA_COOKIE)!));
    expect(sealed).toMatchObject({ password_change_token: 'pwc-secret-1' });
    expect(session).toBeDefined();
  });

  describe('POST mfa', () => {
    const mfaRoutes = (extra: Routes = {}): Routes => ({ 'POST /login/mfa': { status: 200, body: tokens }, ...extra });
    const withCookie = async (extra: Record<string, unknown> = {}) => ({ cookie: await mfaCookieHeader({ mfa_token: 'mfa-secret-1', exp: T0 + 300_000, ...extra }) });

    test('reads the token from the cookie, sends it with the code, and writes the session exactly as finish does', async () => {
      const { post, id, session } = setup(mfaRoutes());
      const res = await post('/mfa', { code: '123456', method: 'totp', trust_device: true }, await withCookie());
      expect(res.status).toBe(200);
      const body = await json(res);
      expect(body).toMatchObject({ ok: true, user: { id: 'u-1', name: 'Asha' } });
      expect(JSON.stringify(body)).not.toContain('r-secret');
      expect(id.callsTo('POST /login/mfa')[0]!.body).toMatchObject({ mfa_token: 'mfa-secret-1', code: '123456', method: 'totp', trust_device: true, client_id: 'test-app' });
      const set = res.headers.getSetCookie();
      const sessionCookie = cookieNamed(res, 'treato_test_session')!;
      expect(await session.unseal(cookieValue(sessionCookie))).toMatchObject({ access_token: ACCESS, refresh_token: 'r-secret', user: { id: 'u-1' } });
      // the challenge cookie is spent
      expect(set.find((c) => c.startsWith(`${MFA_COOKIE}=`))).toMatch(/Max-Age=0$/);
    });

    test('goes through accept: a refusal revokes the session at Treato ID, writes no session and clears the challenge', async () => {
      const accept = vi.fn(async () => ({ ok: false as const, status: 403, error: 'No seat.', code: 'no_seat' }));
      const { post, id } = setup(mfaRoutes({ 'POST /token/revoke': { status: 200 } }), { accept });
      const res = await post('/mfa', { code: '123456' }, await withCookie());
      expect(res.status).toBe(403);
      expect(await json(res)).toEqual({ error: 'No seat.', code: 'no_seat' });
      expect(cookieNamed(res, 'treato_test_session')).toBeUndefined();
      expect(cookieNamed(res, MFA_COOKIE)).toMatch(/Max-Age=0$/);
      expect(accept).toHaveBeenCalledOnce();
      expect(id.callsTo('POST /token/revoke')[0]!.body).toMatchObject({ token: 'r-secret' });
    });

    test('with no challenge cookie it is 401 mfa_expired and Treato ID is not called', async () => {
      const { post, id } = setup(mfaRoutes());
      const res = await post('/mfa', { code: '123456' });
      expect(res.status).toBe(401);
      expect((await json(res)).code).toBe('mfa_expired');
      expect(id.calls).toHaveLength(0);
    });

    test('a challenge older than five minutes, or sealed for another purpose, is refused', async () => {
      const { post, id, clock } = setup(mfaRoutes());
      clock.now = T0 + 301_000;
      const old = await post('/mfa', { code: '123456' }, await withCookie());
      expect((await json(old)).code).toBe('mfa_expired');
      expect(cookieNamed(old, MFA_COOKIE)).toMatch(/Max-Age=0$/);
      clock.now = T0;
      const stolen = await createSealer({ secret: SECRET }).seal({ mfa_token: 'x', exp: T0 + 300_000 });
      const other = await post('/mfa', { code: '123456' }, { cookie: `${MFA_COOKIE}=${stolen}` });
      expect((await json(other)).code).toBe('mfa_expired');
      expect(id.calls).toHaveLength(0);
    });

    test('a wrong code is 400 wrong_code and the challenge stays for another try', async () => {
      const { post } = setup(mfaRoutes({ 'POST /login/mfa': { status: 401, body: { error: 'Invalid TOTP code' } } }));
      const res = await post('/mfa', { code: '000000' }, await withCookie());
      expect(res.status).toBe(400);
      expect((await json(res)).code).toBe('wrong_code');
      expect(cookieNamed(res, MFA_COOKIE)).toBeUndefined();
    });

    test('an expired or burned token clears the challenge: 401 mfa_expired; too many attempts too', async () => {
      const gone = setup(mfaRoutes({ 'POST /login/mfa': { status: 401, body: { error: 'Invalid or expired MFA token' } } }));
      const a = await gone.post('/mfa', { code: '123456' }, await withCookie());
      expect(a.status).toBe(401);
      expect((await json(a)).code).toBe('mfa_expired');
      expect(cookieNamed(a, MFA_COOKIE)).toMatch(/Max-Age=0$/);
      const burned = setup(mfaRoutes({ 'POST /login/mfa': { status: 429, body: { error: 'Too many MFA attempts. Please log in again.' } } }));
      const b = await burned.post('/mfa', { code: '123456' }, await withCookie());
      expect(b.status).toBe(429);
      expect(cookieNamed(b, MFA_COOKIE)).toMatch(/Max-Age=0$/);
    });

    test('a 429 from a rate limiter (no body, challenge not burned) keeps the challenge for another try', async () => {
      const { post } = setup(mfaRoutes({ 'POST /login/mfa': { status: 429, headers: { 'Retry-After': '7' } } }));
      const res = await post('/mfa', { code: '123456' }, await withCookie());
      expect(res.status).toBe(429);
      expect(res.headers.get('Retry-After')).toBe('7');
      expect(cookieNamed(res, MFA_COOKIE)).toBeUndefined();
    });

    test('in production a mfaCookieName that already has __Host- is not prefixed twice', async () => {
      const { post } = setup({ 'POST /login/passkey/finish': { status: 200, body: mfaChallenge } }, { mfaCookieName: '__Host-mine' }, { secure: true, hostPrefixSince: T0 });
      const res = await post('/finish', { session_id: 'ws-1', credential: {} });
      expect(res.headers.getSetCookie()[0]).toMatch(/^__Host-mine=/);
    });

    test('needs a code, and a known method', async () => {
      const { post, id } = setup(mfaRoutes());
      expect((await post('/mfa', {}, await withCookie())).status).toBe(400);
      expect((await post('/mfa', { code: '1', method: 'sms' }, await withCookie())).status).toBe(400);
      expect(id.calls).toHaveLength(0);
    });

    test('a further step after the code (a breach password change) is sealed again, not shown', async () => {
      const { post, id } = setup(mfaRoutes({ 'POST /login/mfa': { status: 200, body: { password_change_required: true, password_change_token: 'pwc-2', access_token: null } } }));
      const res = await post('/mfa', { code: '123456' }, await withCookie());
      expect(await json(res)).toEqual({ ok: false, password_change_required: true });
      const sealed = await createSealer({ secret: SECRET }).for('passkey-mfa').unseal<Record<string, unknown>>(cookieValue(cookieNamed(res, MFA_COOKIE)!));
      expect(sealed).toMatchObject({ password_change_token: 'pwc-2' });
      expect(sealed.mfa_token).toBeUndefined();
      expect(id.calls).toHaveLength(1);
    });
  });

  describe('POST password-change', () => {
    test('sends the sealed token with the new password; the person signs in again afterwards, and the cookie is spent', async () => {
      const { post, id } = setup({ 'POST /login/password-change': { status: 200, body: { message: 'Password updated' } } });
      const cookie = await mfaCookieHeader({ password_change_token: 'pwc-secret-1', exp: T0 + 300_000 });
      const res = await post('/password-change', { new_password: 'Correct-horse-9' }, { cookie });
      expect(res.status).toBe(200);
      expect(await json(res)).toEqual({ ok: true, requires_sign_in: true });
      expect(id.callsTo('POST /login/password-change')[0]!.body).toEqual({ password_change_token: 'pwc-secret-1', new_password: 'Correct-horse-9' });
      expect(cookieNamed(res, MFA_COOKIE)).toMatch(/Max-Age=0$/);
    });

    test('a refused password (policy, breach) keeps the token for another try and says why', async () => {
      const { post } = setup({ 'POST /login/password-change': { status: 400, body: { error: 'Password is too common' } } });
      const cookie = await mfaCookieHeader({ password_change_token: 'pwc-secret-1', exp: T0 + 300_000 });
      const res = await post('/password-change', { new_password: 'password' }, { cookie });
      expect(res.status).toBe(400);
      expect(typeof (await json(res)).error).toBe('string');
      expect(cookieNamed(res, MFA_COOKIE)).toBeUndefined();
    });

    test('with no token cookie it is 401 mfa_expired', async () => {
      const { post, id } = setup();
      const res = await post('/password-change', { new_password: 'Correct-horse-9' });
      expect(res.status).toBe(401);
      expect(id.calls).toHaveLength(0);
    });
  });
});

// ── Minor 1 and 2 ───────────────────────────────────────────────────────────────────────────────────────────────

describe('sign-in that fails after Treato ID said yes (Minor 1)', () => {
  test('accept() throwing revokes the session at Treato ID, writes no cookie and says one plain sentence', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { post, id } = setup(
      { 'POST /login/passkey/finish': { status: 200, body: tokens }, 'POST /token/revoke': { status: 200 } },
      { accept: async () => { throw new Error('seat db down'); } },
    );
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    expect(res.status).toBe(500);
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(JSON.stringify(await json(res))).not.toContain('seat db down');
    expect(id.callsTo('POST /token/revoke')[0]!.body).toMatchObject({ token: 'r-secret' });
  });

  test('user() throwing does the same', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { post, id } = setup(
      { 'POST /login/passkey/finish': { status: 200, body: tokens }, 'POST /token/revoke': { status: 200 } },
      { user: async () => { throw new Error('lookup failed'); } },
    );
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    expect(res.status).toBe(500);
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(id.callsTo('POST /token/revoke')).toHaveLength(1);
  });
});

describe('the refresh limit reaches the cookie (Minor 2)', () => {
  test('refresh_absolute_expires_at from Treato ID becomes refresh_expires_at in the session', async () => {
    const limit = new Date(T0 + 2 * 3_600_000).toISOString();
    const { post, session } = setup({ 'POST /login/passkey/finish': { status: 200, body: { ...tokens, refresh_absolute_expires_at: limit } } });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    const sealed = await session.unseal(cookieValue(cookieNamed(res, 'treato_test_session')!));
    expect(sealed.refresh_expires_at).toBe(T0 + 2 * 3_600_000);
  });

  test('it is handed to accept and user too, and absent stays absent', async () => {
    const accept = vi.fn(async () => ({ ok: true as const }));
    const { post, session } = setup({ 'POST /login/passkey/finish': { status: 200, body: tokens } }, { accept });
    const res = await post('/finish', { session_id: 'ws-1', credential: {} });
    expect((await session.unseal(cookieValue(cookieNamed(res, 'treato_test_session')!))).refresh_expires_at).toBeUndefined();
    expect(accept).toHaveBeenCalledOnce();
  });
});
