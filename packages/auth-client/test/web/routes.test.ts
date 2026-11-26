import { describe, expect, test, vi } from 'vitest';

import { createSecurityRoutes, createWebSession, type WebSessionData } from '../../src/web';
import { fakeId, ID_URL, jwt, SECRET, type Answer, type Answerer } from './fake-id';

const T0 = Date.parse('2027-02-01T09:00:00Z');
const ACCESS = jwt({ sub: 'u-1' });
const REFRESH = 'refresh-secret-1';
const PROOF = 'spt_' + 'a'.repeat(43);

type Routes = Record<string, Answerer | Answer>;

function setup(routes: Routes = {}, options: { sessionOptions?: Record<string, unknown>; routeOptions?: Record<string, unknown> } = {}) {
  const id = fakeId(routes);
  const clock = { now: T0 + 60_000 };
  const session = createWebSession({
    secret: SECRET,
    cookieName: 'treato_test_session',
    secure: false,
    auth: { baseUrl: ID_URL, clientId: 'test-app', clientSecret: 'shh', fetch: id.fetch },
    now: () => clock.now,
    legacyStartedAt: T0,
    ...options.sessionOptions,
  });
  const security = createSecurityRoutes({ session, ...options.routeOptions });
  const data = (overrides: Partial<WebSessionData> = {}): WebSessionData => ({
    access_token: ACCESS,
    refresh_token: REFRESH,
    expires_at: T0 + 10 * 60_000,
    started_at: T0,
    active_at: T0 + 30_000,
    user: { id: 'u-1', name: 'Asha' },
    ...overrides,
  });
  async function call(method: string, path: string, init: { body?: unknown; headers?: Record<string, string>; signedIn?: boolean | WebSessionData } = {}) {
    const headers: Record<string, string> = { origin: 'http://app.test', ...init.headers };
    if (init.body !== undefined) headers['content-type'] = 'application/json';
    if (init.signedIn !== false) {
      const s = typeof init.signedIn === 'object' ? init.signedIn : data();
      headers.cookie = `treato_test_session=${await session.seal(s)}`;
    }
    const request = new Request(`http://app.test/api/auth/security${path}`, { method, headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
    return security.handle(request);
  }
  return { id, clock, session, security, call, data };
}

const json = async (res: Response) => res.json() as Promise<any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const bearerOf = (c: { headers: Record<string, string> }) => c.headers.authorization;

describe('every answer', () => {
  test('is not cached', async () => {
    const { call } = setup({ 'GET /sessions': { status: 200, body: { sessions: [] } } });
    expect((await call('GET', '/sessions')).headers.get('cache-control')).toBe('no-store');
    expect((await call('GET', '/nowhere')).headers.get('cache-control')).toBe('no-store');
    expect((await call('GET', '/sessions', { signedIn: false })).headers.get('cache-control')).toBe('no-store');
  });
});

describe('routing', () => {
  test('a path outside the base path, or unknown under it, is a 404 that does not call Treato ID', async () => {
    const { security, call, id } = setup();
    expect((await security.handle(new Request('http://app.test/other/sessions'))).status).toBe(404);
    expect((await call('GET', '/nowhere')).status).toBe(404);
    expect(id.calls).toHaveLength(0);
  });

  test('a known path with the wrong method is a 405 that names the right ones', async () => {
    const { call } = setup();
    const res = await call('PUT', '/sessions');
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toBe('GET');
  });

  test('the base path is the app\'s to choose, and a trailing slash is fine', async () => {
    const { session } = setup();
    const id = fakeId({ 'GET /sessions': { status: 200, body: { sessions: [] } } });
    const other = createWebSession({ secret: SECRET, cookieName: 'c', secure: false, auth: { baseUrl: ID_URL, clientId: 'a', fetch: id.fetch }, now: () => T0 + 60_000, legacyStartedAt: T0 });
    const routes = createSecurityRoutes({ session: other, basePath: '/account/api/' });
    const cookie = `c=${await other.seal({ access_token: ACCESS, refresh_token: 'r', expires_at: T0 + 600_000, started_at: T0, active_at: T0 + 30_000 })}`;
    const res = await routes.handle(new Request('http://app.test/account/api/sessions/', { headers: { cookie } }));
    expect(res.status).toBe(200);
    void session;
  });

  test('works as a TanStack Start handler ({ request }) and a Next route handler (request, context)', async () => {
    const { security, session, data } = setup({ 'GET /sessions': { status: 200, body: { sessions: [] } } });
    const request = () =>
      new Request('http://app.test/api/auth/security/sessions', { headers: { cookie: `treato_test_session=VALUE` } });
    const cookie = `treato_test_session=${await session.seal(data())}`;
    const make = () => new Request('http://app.test/api/auth/security/sessions', { headers: { cookie } });
    expect((await security.handlers.GET({ request: make() })).status).toBe(200);
    expect((await security.handlers.GET(make(), { params: Promise.resolve({ path: ['sessions'] }) })).status).toBe(200);
    expect(Object.keys(security.handlers).sort()).toEqual(['DELETE', 'GET', 'POST']);
    void request;
  });
});

describe('the guard', () => {
  test('a state change from another site never reaches the session or Treato ID', async () => {
    const { call, id } = setup({ 'POST /sessions/revoke-all': { status: 200, body: { revoked_count: 1 } } });
    const res = await call('POST', '/sessions/revoke-others', { headers: { origin: 'https://evil.example' } });
    expect(res.status).toBe(403);
    expect((await json(res)).code).toBe('CROSS_ORIGIN');
    expect(id.calls).toHaveLength(0);
    expect(res.headers.getSetCookie()).toEqual([]);
  });

  test('a body that is not JSON is a 415', async () => {
    const { security, session, data } = setup();
    const cookie = `treato_test_session=${await session.seal(data())}`;
    const res = await security.handle(
      new Request('http://app.test/api/auth/security/password', { method: 'POST', headers: { origin: 'http://app.test', cookie, 'content-type': 'text/plain' }, body: '{}' }),
    );
    expect(res.status).toBe(415);
  });

  test('a body that is not valid JSON, or not an object, is a 400', async () => {
    const { security, session, data } = setup();
    const cookie = `treato_test_session=${await session.seal(data())}`;
    for (const body of ['{nope', '[1]', '"x"', 'null']) {
      const res = await security.handle(
        new Request('http://app.test/api/auth/security/password', { method: 'POST', headers: { origin: 'http://app.test', cookie, 'content-type': 'application/json' }, body }),
      );
      expect(res.status, body).toBe(400);
    }
  });
});

describe('who is asking', () => {
  test('no cookie: 401 unauthenticated, and Treato ID is not called', async () => {
    const { call, id } = setup();
    const res = await call('GET', '/sessions', { signedIn: false });
    expect(res.status).toBe(401);
    expect((await json(res)).code).toBe('unauthenticated');
    expect(id.calls).toHaveLength(0);
  });

  test('a session past its cap: 401 session_ended and the cookie is cleared', async () => {
    const { call, clock, session } = setup();
    clock.now = T0 + 2 * 3_600_000;
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(401);
    expect((await json(res)).code).toBe('session_ended');
    expect(res.headers.getSetCookie()).toEqual(session.clear());
  });

  test('Treato ID down while refreshing: 503 and the cookie is kept', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { call, data } = setup({ 'POST /token': { status: 503 } });
    const res = await call('GET', '/sessions', { signedIn: data({ expires_at: 0 }) });
    expect(res.status).toBe(503);
    expect(res.headers.getSetCookie()).toEqual([]);
  });

  test('GET /session says who, with no tokens; an anonymous visitor gets 200 { authenticated: false }', async () => {
    const { call } = setup();
    const signed = await json(await call('GET', '/session'));
    expect(signed).toMatchObject({ authenticated: true, user: { id: 'u-1', name: 'Asha' } });
    expect(JSON.stringify(signed)).not.toContain(ACCESS);
    expect(JSON.stringify(signed)).not.toContain(REFRESH);
    const anon = await call('GET', '/session', { signedIn: false });
    expect(anon.status).toBe(200);
    expect(await json(anon)).toEqual({ authenticated: false });
  });

  test('POST /sign-out revokes the refresh token (with the hint), clears the cookie, and says ok', async () => {
    const { call, id, session } = setup({ 'POST /token/revoke': { status: 200 } });
    const res = await call('POST', '/sign-out');
    expect(res.status).toBe(200);
    expect(await json(res)).toEqual({ ok: true });
    expect(id.callsTo('POST /token/revoke')[0]!.body).toEqual({ token: REFRESH, token_type_hint: 'refresh_token', client_id: 'test-app' });
    expect(res.headers.getSetCookie()).toEqual(session.clear());
  });

  test('sign-out clears the cookie even when revoking fails, or when nobody was signed in', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const failing = setup({ 'POST /token/revoke': { status: 500 } });
    const a = await failing.call('POST', '/sign-out');
    expect(a.status).toBe(200);
    expect(a.headers.getSetCookie()).toEqual(failing.session.clear());
    const none = setup();
    const b = await none.call('POST', '/sign-out', { signedIn: false });
    expect(b.status).toBe(200);
    expect(b.headers.getSetCookie()).toEqual(none.session.clear());
    expect(none.id.calls).toHaveLength(0);
  });
});

describe('sessions', () => {
  const list = { sessions: [{ id: 's-1', is_current: true, device_name: 'Mac', browser: 'Safari', os: 'macOS', city: 'Pune', country: 'IN', location: 'Pune, IN', ip_address: '1.2.3.4', created_at: 'a', last_used_at: 'b', last_used: 'b', app_source: null, device_type: null }], authz_version: 3 };

  test('GET lists them with the access token as bearer', async () => {
    const { call, id } = setup({ 'GET /sessions': { status: 200, body: list } });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(200);
    expect((await json(res)).sessions[0]).toMatchObject({ id: 's-1', is_current: true, browser: 'Safari', location: 'Pune, IN' });
    expect(bearerOf(id.calls[0]!)).toBe(`Bearer ${ACCESS}`);
  });

  test('DELETE /sessions/:id revokes one', async () => {
    const { call, id } = setup({ 'DELETE /sessions/s-2': { status: 204 } });
    const res = await call('DELETE', '/sessions/s-2');
    expect(res.status).toBe(200);
    expect(await json(res)).toEqual({ ok: true });
    expect(id.calls[0]!.path).toBe('/sessions/s-2');
  });

  test('an id with odd characters is a 400 and never reaches Treato ID', async () => {
    const { call, id } = setup();
    for (const bad of ['..%2Fpassword', 'a%20b', 'x%2F..%2Fy']) {
      expect((await call('DELETE', `/sessions/${bad}`)).status, bad).toBe(400);
    }
    expect(id.calls).toHaveLength(0);
  });

  test('a session that is not found is a 404 with a plain sentence', async () => {
    const { call } = setup({ 'DELETE /sessions/s-9': { status: 404, body: { error: 'Not found' } } });
    const res = await call('DELETE', '/sessions/s-9');
    expect(res.status).toBe(404);
    expect(typeof (await json(res)).error).toBe('string');
  });

  test('POST /sessions/revoke-others signs out every other device and says how many', async () => {
    const { call, id } = setup({ 'POST /sessions/revoke-all': { status: 200, body: { revoked_count: 3 } } });
    const res = await call('POST', '/sessions/revoke-others');
    expect(await json(res)).toEqual({ revoked_count: 3 });
    expect(id.calls[0]!.method).toBe('POST');
  });
});

describe('password', () => {
  test('changes it: current and new go to PUT /password', async () => {
    const { call, id } = setup({ 'PUT /password': { status: 200, body: { message: 'ok', warnings: ['weak'] } } });
    const res = await call('POST', '/password', { body: { current_password: 'old', new_password: 'new-pass-9' } });
    expect(res.status).toBe(200);
    expect(await json(res)).toEqual({ ok: true, warnings: ['weak'] });
    expect(id.calls[0]!.body).toEqual({ current_password: 'old', new_password: 'new-pass-9' });
  });

  test('a missing or non-string field is a 400 that does not call Treato ID', async () => {
    const { call, id } = setup();
    expect((await call('POST', '/password', { body: { current_password: 'old' } })).status).toBe(400);
    expect((await call('POST', '/password', { body: { current_password: 1, new_password: 'x' } })).status).toBe(400);
    expect(id.calls).toHaveLength(0);
  });

  test('a wrong current password is a 400 (not a 401: the person is still signed in) and is NOT retried', async () => {
    const { call, id } = setup({ 'PUT /password': { status: 401, body: { error: 'Current password is incorrect' } } });
    const res = await call('POST', '/password', { body: { current_password: 'x', new_password: 'new-pass-9' } });
    expect(res.status).toBe(400);
    expect((await json(res)).code).toBe('wrong_password');
    expect(id.callsTo('PUT /password')).toHaveLength(1);
    expect(id.callsTo('POST /token')).toHaveLength(0);
  });

  test('a policy refusal keeps Treato ID\'s sentence so the person can fix the password', async () => {
    const { call } = setup({ 'PUT /password': { status: 400, body: { error: 'password_policy', message: 'Use at least 12 characters.' } } });
    const res = await call('POST', '/password', { body: { current_password: 'x', new_password: 'short' } });
    expect(res.status).toBe(400);
    expect(await json(res)).toMatchObject({ error: 'Use at least 12 characters.', code: 'password_policy' });
  });

  test('rate limited: 429 with Retry-After', async () => {
    const { call } = setup({ 'PUT /password': { status: 429, headers: { 'retry-after': '30' } } });
    const res = await call('POST', '/password', { body: { current_password: 'x', new_password: 'new-pass-9' } });
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('30');
  });
});

describe('authenticator app and backup codes', () => {
  test('GET /totp: whether it is on and how many backup codes are left', async () => {
    const { call } = setup({ 'GET /2fa/totp/status': { status: 200, body: { enabled: true, has_backup_codes: true, backup_codes_remaining: 7 } } });
    expect(await json(await call('GET', '/totp'))).toEqual({ enabled: true, has_backup_codes: true, backup_codes_remaining: 7 });
  });

  test('POST /totp/setup returns the QR and secret; the step-up proof is forwarded as X-Treato-Step-Up', async () => {
    const { call, id } = setup({ 'POST /2fa/totp/setup': { status: 200, body: { qr_code: 'data:image/png;base64,AAA', qr_uri: 'otpauth://totp/x', secret: 'ABC' } } });
    const res = await call('POST', '/totp/setup', { body: {}, headers: { 'x-treato-step-up': PROOF } });
    expect(await json(res)).toEqual({ qr_code: 'data:image/png;base64,AAA', qr_uri: 'otpauth://totp/x', secret: 'ABC' });
    expect(id.calls[0]!.headers['x-treato-step-up']).toBe(PROOF);
  });

  test('a proof that does not look like one is not forwarded', async () => {
    const { call, id } = setup({ 'POST /2fa/totp/setup': { status: 200, body: { qr_code: '', qr_uri: '', secret: '' } } });
    for (const bad of ['x'.repeat(300), 'nope', 'spt_a b']) {
      await call('POST', '/totp/setup', { body: {}, headers: { 'x-treato-step-up': bad } });
    }
    expect(id.calls.every((c) => c.headers['x-treato-step-up'] === undefined)).toBe(true);
  });

  test('setup while the app is already on needs the current code, which goes through', async () => {
    const { call, id } = setup({ 'POST /2fa/totp/setup': (c) => (c.body?.code ? { status: 200, body: { qr_code: '', qr_uri: '', secret: 'NEW' } } : { status: 409, body: { error: 'conflict' } }) });
    const refused = await call('POST', '/totp/setup', { body: {} });
    expect(refused.status).toBe(409);
    expect((await json(refused)).code).toBe('code_required');
    expect((await call('POST', '/totp/setup', { body: { code: '123456' } })).status).toBe(200);
    expect(id.calls[1]!.body).toEqual({ code: '123456' });
  });

  test('a factor that needs a step-up proof says so with a code the screen can act on', async () => {
    const { call } = setup({ 'POST /2fa/totp/setup': { status: 403, body: { error: 'step_up_required' } } });
    const res = await call('POST', '/totp/setup', { body: {} });
    expect(res.status).toBe(403);
    expect((await json(res)).code).toBe('step_up_required');
  });

  test('POST /totp/enable confirms with a code and returns the backup codes once', async () => {
    const { call, id } = setup({ 'POST /2fa/totp/enable': { status: 200, body: { enabled: true, backup_codes: ['aaaa-bbbb', 'cccc-dddd'] } } });
    const res = await call('POST', '/totp/enable', { body: { code: '123456' } });
    expect(await json(res)).toEqual({ enabled: true, backup_codes: ['aaaa-bbbb', 'cccc-dddd'] });
    expect(id.calls[0]!.body).toEqual({ code: '123456' });
  });

  test('a wrong code is a 400 wrong_code (not a 401)', async () => {
    const { call } = setup({ 'POST /2fa/totp/enable': { status: 400, body: { error: 'Invalid code' } } });
    const res = await call('POST', '/totp/enable', { body: { code: '000000' } });
    expect(res.status).toBe(400);
    expect((await json(res)).code).toBe('wrong_code');
  });

  test('POST /totp/disable sends DELETE /2fa/totp with the code', async () => {
    const { call, id } = setup({ 'DELETE /2fa/totp': { status: 200, body: { disabled: true } } });
    const res = await call('POST', '/totp/disable', { body: { code: '123456' } });
    expect(await json(res)).toEqual({ disabled: true });
    expect(id.calls[0]!.method).toBe('DELETE');
    expect(id.calls[0]!.body).toEqual({ code: '123456' });
  });

  test('a code must be a string; an empty body is a 400 without a call', async () => {
    const { call, id } = setup();
    expect((await call('POST', '/totp/enable', { body: {} })).status).toBe(400);
    expect((await call('POST', '/totp/disable', { body: { code: 5 } })).status).toBe(400);
    expect(id.calls).toHaveLength(0);
  });

  test('backup codes: count, and regenerate returns the new ones', async () => {
    const { call } = setup({
      'GET /2fa/backup/count': { status: 200, body: { count: 4 } },
      'POST /2fa/backup/regenerate': { status: 200, body: { codes: ['a', 'b'], count: 2 } },
    });
    expect(await json(await call('GET', '/backup-codes'))).toEqual({ count: 4 });
    expect(await json(await call('POST', '/backup-codes/regenerate'))).toEqual({ codes: ['a', 'b'], count: 2 });
  });
});

describe('passkeys', () => {
  test('lists, removes one, and starts and finishes adding one (the proof goes with the start)', async () => {
    const { call, id } = setup({
      'GET /2fa/passkeys': { status: 200, body: { passkeys: [{ id: 'p-1', name: 'Mac', created_at: 1, last_used_at: null, platform: null, aaguid: null }] } },
      'DELETE /2fa/passkeys/p-1': { status: 204 },
      'POST /2fa/passkey/register/start': { status: 200, body: { challenge: { publicKey: {} }, session_id: 'ws-1' } },
      'POST /2fa/passkey/register/finish': { status: 200, body: { id: 'p-2', name: 'Phone', created_at: 2, last_used_at: null, platform: null, aaguid: null } },
    });
    expect((await json(await call('GET', '/passkeys'))).passkeys[0].id).toBe('p-1');
    expect(await json(await call('DELETE', '/passkeys/p-1'))).toEqual({ ok: true });
    const start = await call('POST', '/passkeys/register/start', { body: {}, headers: { 'x-treato-step-up': PROOF } });
    expect(await json(start)).toEqual({ challenge: { publicKey: {} }, session_id: 'ws-1' });
    expect(id.callsTo('POST /2fa/passkey/register/start')[0]!.headers['x-treato-step-up']).toBe(PROOF);
    const finish = await call('POST', '/passkeys/register/finish', { body: { session_id: 'ws-1', name: 'Phone', credential: { id: 'c' } } });
    expect((await json(finish)).id).toBe('p-2');
    expect(id.callsTo('POST /2fa/passkey/register/finish')[0]!.body).toEqual({ session_id: 'ws-1', name: 'Phone', credential: { id: 'c' } });
  });

  test('finish needs a session id, a name and a credential', async () => {
    const { call, id } = setup();
    expect((await call('POST', '/passkeys/register/finish', { body: { name: 'x' } })).status).toBe(400);
    expect(id.calls).toHaveLength(0);
  });
});

describe('activity', () => {
  const page = { events: [{ id: 'e1', event_type: 'login', description: 'Signed in', severity: 'info', timestamp: 't', icon: 'x', ip_address: '1.1.1.1', user_agent: 'ua', device: null, location: null, details: null }], next_cursor: 'c2', total: 9 };

  test('passes the page size and cursor on, and clamps the size', async () => {
    const { call, id } = setup({ 'GET /account/activity': { status: 200, body: page } });
    expect(await json(await call('GET', '/activity?limit=20&before=c1'))).toMatchObject({ next_cursor: 'c2', total: 9 });
    expect(id.calls[0]!.path).toBe('/account/activity?limit=20&before=c1');
    await call('GET', '/activity?limit=5000');
    expect(id.calls[1]!.path).toBe('/account/activity?limit=100');
    await call('GET', '/activity?limit=abc');
    expect(id.calls[2]!.path).toBe('/account/activity');
  });
});

describe('step-up', () => {
  test('sends a code to the person\'s phone or email', async () => {
    const { call } = setup({ 'POST /account/step-up/otp': { status: 200, body: { channel: 'sms', destination_hint: '••90', request_id: 'r-1', message: 'sent' } } });
    expect(await json(await call('POST', '/step-up/otp'))).toMatchObject({ channel: 'sms', destination_hint: '••90', request_id: 'r-1' });
  });

  test('starts a passkey step-up', async () => {
    const { call } = setup({ 'POST /account/step-up/passkey/start': { status: 200, body: { challenge: { publicKey: {} }, challenge_id: 'ch-1' } } });
    expect(await json(await call('POST', '/step-up/passkey/start'))).toEqual({ challenge: { publicKey: {} }, challenge_id: 'ch-1' });
  });

  test('completes with a code or a passkey answer and gives the proof for one purpose', async () => {
    const { call, id } = setup({ 'POST /account/step-up': { status: 201, body: { proof_token: PROOF, expires_in: 300, purpose: 'factor_enrol' } } });
    const res = await call('POST', '/step-up', { body: { purpose: 'factor_enrol', method: 'passkey', challenge_id: 'ch-1', credential: { id: 'c' } } });
    expect(await json(res)).toEqual({ proof: PROOF, expires_in: 300, purpose: 'factor_enrol' });
    expect(id.calls[0]!.body).toEqual({ purpose: 'factor_enrol', method: 'passkey', challenge_id: 'ch-1', credential: { id: 'c' } });
    await call('POST', '/step-up', { body: { purpose: 'mfa_change', method: 'totp', code: '123456' } });
    expect(id.calls[1]!.body).toEqual({ purpose: 'mfa_change', method: 'totp', code: '123456' });
  });

  test('only the purposes the screen needs are asked for, and only known methods', async () => {
    const { call, id } = setup();
    expect((await call('POST', '/step-up', { body: { purpose: 'account_delete', method: 'totp', code: '1' } })).status).toBe(400);
    expect((await call('POST', '/step-up', { body: { purpose: 'factor_enrol', method: 'carrier-pigeon' } })).status).toBe(400);
    expect(id.calls).toHaveLength(0);
  });

  test('a wrong code is a 400 wrong_code', async () => {
    const { call } = setup({ 'POST /account/step-up': { status: 401, body: { error: 'Invalid code' } } });
    const res = await call('POST', '/step-up', { body: { purpose: 'mfa_change', method: 'totp', code: '000000' } });
    expect(res.status).toBe(400);
    expect((await json(res)).code).toBe('wrong_code');
  });
});

describe('when Treato ID refuses the access token', () => {
  test('an empty 401 refreshes once, retries with the new token, and writes the new cookie', async () => {
    const { call, id } = setup({
      'GET /sessions': (c) => (bearerOf(c) === 'Bearer access-new' ? { status: 200, body: { sessions: [] } } : { status: 401 }),
      'POST /token': { status: 200, body: { access_token: 'access-new', refresh_token: 'refresh-new', expires_in: 900 } },
    });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(200);
    expect(id.callsTo('GET /sessions')).toHaveLength(2);
    expect(res.headers.getSetCookie()).toHaveLength(1);
  });

  test('the 401 Treato ID really sends ({"error":"Unauthorized"}, its bare-error filler) refreshes once too', async () => {
    const { call, id } = setup({
      'GET /sessions': (c) => (bearerOf(c) === 'Bearer access-new' ? { status: 200, body: { sessions: [] } } : { status: 401, body: { error: 'Unauthorized' } }),
      'POST /token': { status: 200, body: { access_token: 'access-new', refresh_token: 'refresh-new', expires_in: 900 } },
    });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(200);
    expect(id.callsTo('GET /sessions')).toHaveLength(2);
  });

  test('a body with more than the filler is an answer, not a token refusal', async () => {
    const { call, id } = setup({ 'GET /sessions': { status: 401, body: { error: 'Unauthorized', detail: 'x' } } });
    await call('GET', '/sessions');
    expect(id.callsTo('POST /token')).toHaveLength(0);
  });

  test('a second refusal is a 401 unauthenticated, not a loop', async () => {
    const { call, id } = setup({
      'GET /sessions': { status: 401 },
      'POST /token': { status: 200, body: { access_token: 'access-new', refresh_token: 'refresh-new', expires_in: 900 } },
    });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(401);
    expect((await json(res)).code).toBe('unauthenticated');
    expect(id.callsTo('GET /sessions')).toHaveLength(2);
  });

  test('a 401 that comes with token_stale also refreshes once', async () => {
    const { call, id } = setup({
      'GET /sessions': (c) => (bearerOf(c) === 'Bearer access-new' ? { status: 200, body: { sessions: [] } } : { status: 401, body: { error: { code: 'token_stale', message: 'stale' } } }),
      'POST /token': { status: 200, body: { access_token: 'access-new', refresh_token: 'refresh-new', expires_in: 900 } },
    });
    expect((await call('GET', '/sessions')).status).toBe(200);
    expect(id.callsTo('POST /token')).toHaveLength(1);
  });
});

describe('failures', () => {
  test('Treato ID unreachable is a 502 with a plain sentence, no stack, and the session is kept', async () => {
    const { session, security, data } = setup();
    const down = createWebSession({ secret: SECRET, cookieName: 'treato_test_session', secure: false, auth: { baseUrl: ID_URL, clientId: 'a', fetch: async () => { throw new TypeError('connect ECONNREFUSED 10.0.0.1'); } }, now: () => T0 + 60_000, legacyStartedAt: T0 });
    const routes = createSecurityRoutes({ session: down });
    const cookie = `treato_test_session=${await session.seal(data())}`;
    const res = await routes.handle(new Request('http://app.test/api/auth/security/sessions', { headers: { cookie } }));
    expect(res.status).toBe(502);
    const body = await json(res);
    expect(JSON.stringify(body)).not.toContain('ECONNREFUSED');
    expect(typeof body.error).toBe('string');
    void security;
  });

  test('a Treato ID call that blows up is a 502, not a crash', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { call } = setup({ 'GET /sessions': () => { throw new Error('boom'); } });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(502);
  });
});

describe('what the browser never sees', () => {
  test('no route answers with the access token or the refresh token', async () => {
    const tokens = { access_token: 'LEAK-ACCESS', refresh_token: 'LEAK-REFRESH' };
    const { call, data } = setup({
      'GET /sessions': { status: 200, body: { sessions: [], ...tokens } },
      'GET /2fa/totp/status': { status: 200, body: { enabled: false, has_backup_codes: false, backup_codes_remaining: 0, ...tokens } },
      'PUT /password': { status: 200, body: { message: 'x', warnings: null, ...tokens } },
    });
    const signed = data({ access_token: 'LEAK-ACCESS', refresh_token: 'LEAK-REFRESH' });
    for (const [method, path, body] of [['GET', '/sessions'], ['GET', '/totp'], ['POST', '/password', { current_password: 'a', new_password: 'b' }], ['GET', '/session']] as const) {
      const text = await (await call(method, path, { body, signedIn: signed })).text();
      expect(text, path).not.toContain('LEAK');
    }
  });
});

describe('a refresh that fails after the API refused the token (Minor 3)', () => {
  test('Treato ID refused the refresh token: 401 session_ended and the dead cookie is cleared', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { call, session } = setup({
      'GET /sessions': { status: 401 },
      'POST /token': { status: 400, body: { error: 'invalid_grant', error_description: 'gone' } },
    });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(401);
    expect((await json(res)).code).toBe('session_ended');
    expect(res.headers.getSetCookie()).toEqual(session.clear());
  });

  test('Treato ID could not be reached to refresh: 503 unavailable, the cookie is kept', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { call } = setup({ 'GET /sessions': { status: 401 }, 'POST /token': { status: 503 } });
    const res = await call('GET', '/sessions');
    expect(res.status).toBe(503);
    expect((await json(res)).code).toBe('unavailable');
    expect(res.headers.getSetCookie()).toEqual([]);
  });
});

describe('step-up proofs reach the routes that will need them (M2)', () => {
  const cases: Array<{ name: string; method: string; path: string; body?: unknown; upstream: string; ok: { status: number; body?: unknown } }> = [
    { name: 'backup-codes/regenerate', method: 'POST', path: '/backup-codes/regenerate', upstream: 'POST /2fa/backup/regenerate', ok: { status: 200, body: { codes: ['a'], count: 1 } } },
    { name: 'totp/disable', method: 'POST', path: '/totp/disable', body: { code: '123456' }, upstream: 'DELETE /2fa/totp', ok: { status: 200, body: { disabled: true } } },
    { name: 'passkeys/:id', method: 'DELETE', path: '/passkeys/p-1', upstream: 'DELETE /2fa/passkeys/p-1', ok: { status: 204 } },
    { name: 'sessions/revoke-others', method: 'POST', path: '/sessions/revoke-others', upstream: 'POST /sessions/revoke-all', ok: { status: 200, body: { revoked_count: 1 } } },
    { name: 'password', method: 'POST', path: '/password', body: { current_password: 'x', new_password: 'new-pass-9' }, upstream: 'PUT /password', ok: { status: 200, body: {} } },
  ];

  for (const c of cases) {
    test(`${c.name}: a well-formed X-Treato-Step-Up is forwarded, a malformed one is dropped`, async () => {
      const { call, id } = setup({ [c.upstream]: c.ok });
      await call(c.method, c.path, { body: c.body, headers: { 'x-treato-step-up': PROOF } });
      expect(id.callsTo(c.upstream)[0]!.headers['x-treato-step-up']).toBe(PROOF);
      await call(c.method, c.path, { body: c.body, headers: { 'x-treato-step-up': 'not a proof' } });
      expect(id.callsTo(c.upstream)[1]!.headers['x-treato-step-up']).toBeUndefined();
    });

    test(`${c.name}: a 403 step_up_required carries its purpose through to the page`, async () => {
      const { call } = setup({ [c.upstream]: { status: 403, body: { error: 'step_up_required', message: 'step_up_required', purpose: 'mfa_change' } } });
      const res = await call(c.method, c.path, { body: c.body });
      expect(res.status).toBe(403);
      expect(await json(res)).toMatchObject({ code: 'step_up_required', purpose: 'mfa_change' });
    });
  }

  test('a purpose that is not a plain snake_case word is not passed on, and only step_up_required carries one', async () => {
    const odd = setup({ 'DELETE /2fa/totp': { status: 403, body: { error: 'step_up_required', message: 'x', purpose: '<script>alert(1)</script>' } } });
    const a = await json(await odd.call('POST', '/totp/disable', { body: { code: '1' } }));
    expect(a.code).toBe('step_up_required');
    expect(a.purpose).toBeUndefined();
    const other = setup({ 'DELETE /2fa/totp': { status: 403, body: { error: 'forbidden', message: 'no', purpose: 'mfa_change' } } });
    expect((await json(await other.call('POST', '/totp/disable', { body: { code: '1' } }))).purpose).toBeUndefined();
  });

  test('a step_up_required with no purpose (an older Treato ID) says none', async () => {
    const { call } = setup({ 'DELETE /2fa/totp': { status: 403, body: { error: 'step_up_required', message: 'step_up_required' } } });
    const body = await json(await call('POST', '/totp/disable', { body: { code: '1' } }));
    expect(body.code).toBe('step_up_required');
    expect('purpose' in body).toBe(false);
  });
});

describe('401 session_required on step-up (Minor 4)', () => {
  test('is 401 unauthenticated (the session is gone), not 400 wrong_code', async () => {
    const { call } = setup({ 'POST /account/step-up': { status: 401, body: { error: 'session_required', message: 'Sign in again to continue.' } } });
    const res = await call('POST', '/step-up', { body: { purpose: 'mfa_change', method: 'totp', code: '123456' } });
    expect(res.status).toBe(401);
    expect((await json(res)).code).toBe('unauthenticated');
  });
});
