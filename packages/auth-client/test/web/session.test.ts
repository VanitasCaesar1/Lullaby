import { describe, expect, test, vi } from 'vitest';

import { createWebSession, SealError, type WebSessionData } from '../../src/web';
import { fakeId, ID_URL, jwt, SECRET, type Answer, type Answerer } from './fake-id';

const T0 = Date.parse('2027-02-01T09:00:00Z');
const HOUR = 3_600_000;
const DAY = 86_400_000;
const ACCESS = jwt({ sub: 'doc-1', name: 'Dr Asha' });

type Routes = Record<string, Answerer | Answer>;

function setup(routes: Routes = {}, options: Record<string, unknown> = {}) {
  const id = fakeId(routes);
  const clock = { now: T0 };
  const session = createWebSession({
    secret: SECRET,
    cookieName: 'lullaby_test_session',
    secure: false,
    auth: { baseUrl: ID_URL, clientId: 'test-app', clientSecret: 'shh', fetch: id.fetch },
    now: () => clock.now,
    legacyStartedAt: T0,
    ...options,
  });
  return { session, id, clock };
}

const tokenRoute = (suffix = 'next'): Answerer => (call) => ({
  status: 200,
  body: { access_token: `access-${call.body.refresh_token}`, refresh_token: `${call.body.refresh_token}-${suffix}`, token_type: 'Bearer', expires_in: 900 },
});

const base = (overrides: Partial<WebSessionData> = {}): WebSessionData => ({
  access_token: ACCESS,
  refresh_token: 'refresh-1',
  expires_at: T0 + 10 * 60_000,
  started_at: T0,
  active_at: T0,
  user: { id: 'doc-1', name: 'Dr Asha' },
  ...overrides,
});

/** The value of the cookie in a Set-Cookie header. */
const first = (setCookie: string | string[]): string => (Array.isArray(setCookie) ? setCookie[0]! : setCookie);
const valueOf = (setCookie: string | string[]) => first(setCookie).split(';')[0]!.split('=').slice(1).join('=');
const maxAgeOf = (setCookie: string | string[]) => Number(/Max-Age=(\d+)/.exec(first(setCookie))?.[1]);
const cookieRequest = async (session: ReturnType<typeof setup>['session'], data: WebSessionData, path = '/x') =>
  new Request(`http://app.test${path}`, { headers: { cookie: `lullaby_test_session=${await session.seal(data)}` } });

describe('options', () => {
  test('a short secret is refused at construction', () => {
    expect(() => createWebSession({ secret: 'short', auth: { baseUrl: ID_URL, clientId: 'a' } })).toThrow(/at least 32/);
  });
});

describe('the cookie', () => {
  test('create() seals the session: tokens, start, activity, Lullaby\'s refresh limit, the user', async () => {
    const { session } = setup();
    const limit = new Date(T0 + 2 * HOUR).toISOString();
    const header = await session.create(
      { access_token: ACCESS, refresh_token: 'r-1', expires_in: 900, refresh_absolute_expires_at: limit },
      { id: 'doc-1' },
    );
    const sealed = await session.unseal(valueOf(header));
    expect(sealed).toMatchObject({ access_token: ACCESS, refresh_token: 'r-1', started_at: T0, active_at: T0, refresh_expires_at: T0 + 2 * HOUR, user: { id: 'doc-1' } });
    expect(sealed.expires_at).toBe(T0 + 900_000);
  });

  test('is HttpOnly, SameSite=Lax, Path=/, with the idle Max-Age, and Secure when asked', async () => {
    const plain = await setup().session.create({ access_token: ACCESS, refresh_token: 'r', expires_in: 900 });
    expect(plain[0]).toMatch(/^lullaby_test_session=[A-Za-z0-9_-]+; HttpOnly; SameSite=Lax; Path=\/; Max-Age=3600$/);
    const secure = await setup({}, { secure: true, hostPrefixSince: T0 }).session.create({ access_token: ACCESS, refresh_token: 'r', expires_in: 900 });
    expect(secure[0]).toContain('; Secure');
  });

  test('clear() expires it', () => {
    expect(setup().session.clear()[0]).toMatch(/^lullaby_test_session=; HttpOnly; SameSite=Lax; Path=\/; Max-Age=0$/);
  });

  test('read() gives the session, or null for none, junk, another secret, or a name that appears twice', async () => {
    const { session } = setup();
    const data = base();
    expect(await session.read(await cookieRequest(session, data))).toEqual(data);
    expect(await session.read(new Request('http://app.test/'))).toBeNull();
    expect(await session.read(new Request('http://app.test/', { headers: { cookie: 'lullaby_test_session=junk' } }))).toBeNull();
    const other = setup({}, { secret: SECRET + 'x' }).session;
    expect(await session.read(await cookieRequest(other, data))).toBeNull();
    const sealed = await session.seal(data);
    const twice = new Request('http://app.test/', { headers: { cookie: `lullaby_test_session=${sealed}; lullaby_test_session=${sealed}` } });
    expect(await session.read(twice)).toBeNull();
  });
});

describe('idle and absolute caps', () => {
  test('a cookie with no activity stamp is not idle; the next write stamps it', () => {
    const { session } = setup();
    expect(session.lapse(base({ active_at: undefined }), T0 + 5 * HOUR)).toBeNull();
    expect(session.needsStamp(base({ active_at: undefined }), T0)).toBe(true);
  });

  test('one hour without a request ends it (idle), 24 hours from sign-in however busy (absolute)', () => {
    const { session } = setup();
    expect(session.lapse(base(), T0 + HOUR - 1000)).toBeNull();
    expect(session.lapse(base(), T0 + HOUR + 1000)).toBe('idle');
    expect(session.lapse(base({ active_at: T0 + DAY - 60_000 }), T0 + DAY - 1000)).toBeNull();
    expect(session.lapse(base({ active_at: T0 + DAY - 60_000 }), T0 + DAY + 1000)).toBe('absolute');
  });

  test('the caps are the app\'s to set', () => {
    const { session } = setup({}, { idleSeconds: 60, absoluteSeconds: 120 });
    expect(session.lapse(base(), T0 + 61_000)).toBe('idle');
    expect(session.lapse(base({ active_at: T0 + 100_000 }), T0 + 121_000)).toBe('absolute');
  });

  test('Lullaby\'s own limit on the refresh token also ends it', () => {
    const { session } = setup();
    const limit = T0 + 2 * HOUR;
    const s = base({ refresh_expires_at: limit });
    expect(session.lapse({ ...s, active_at: limit - 1000 }, limit - 1000)).toBeNull();
    expect(session.lapse({ ...s, active_at: limit + 1000 }, limit + 1000)).toBe('absolute');
  });

  test('max-age is the idle cap, cut by what is left of either limit, never negative', () => {
    const { session } = setup();
    expect(session.maxAge(base(), T0)).toBe(3600);
    expect(session.maxAge(base(), T0 + DAY - 120_000)).toBe(120);
    expect(session.maxAge(base(), T0 + DAY + 1)).toBe(0);
    expect(session.maxAge(base({ refresh_expires_at: T0 + 90_000 }), T0)).toBe(90);
  });

  test('a write is due every five minutes of activity, or when the stamp is missing', () => {
    const { session } = setup();
    expect(session.needsStamp(base(), T0 + 4 * 60_000)).toBe(false);
    expect(session.needsStamp(base(), T0 + 5 * 60_000)).toBe(true);
    expect(session.needsStamp(base({ started_at: undefined }), T0)).toBe(true);
  });

  describe('a cookie made before the caps (no started_at)', () => {
    test('counts from one fixed moment, so replaying it never buys a fresh 24 hours', async () => {
      const { session, clock } = setup();
      const legacy = base({ started_at: undefined, active_at: undefined });
      expect(session.lapse(legacy, T0 + DAY - 1000)).toBeNull();
      expect(session.lapse(legacy, T0 + DAY + 1000)).toBe('absolute');
      clock.now = T0 + HOUR;
      const first = await session.cookieFor(legacy);
      clock.now = T0 + 2 * HOUR;
      const second = await session.cookieFor(legacy);
      expect((await session.unseal(valueOf(first))).started_at).toBe(T0);
      expect((await session.unseal(valueOf(second))).started_at).toBe(T0);
    });

    test('the moment can be a function (the build time) and defaults to when this process started', () => {
      const { session } = setup({}, { legacyStartedAt: () => T0 + 5 });
      expect(session.lapse(base({ started_at: undefined }), T0 + 5 + DAY + 1)).toBe('absolute');
      const dflt = createWebSession({ secret: SECRET, auth: { baseUrl: ID_URL, clientId: 'a' } });
      const real = Date.now();
      expect(dflt.lapse({ ...base({ started_at: undefined }), active_at: real }, real)).toBeNull();
    });
  });
});

describe('refresh', () => {
  const fresh = (id: string, refresh: string): WebSessionData => base({ access_token: `old-${id}`, refresh_token: refresh, expires_at: 0, user: { id } });

  test('asks /token for the refresh_token grant with the client id and secret', async () => {
    const { session, id } = setup({ 'POST /token': tokenRoute() });
    const out = await session.refresh(fresh('a', 'r-a-1'));
    expect(out.kind).toBe('refreshed');
    const call = id.callsTo('POST /token')[0]!;
    expect(call.body).toEqual({ grant_type: 'refresh_token', refresh_token: 'r-a-1', client_id: 'test-app', client_secret: 'shh' });
  });

  test('never hands one person the other one\'s session when both refresh at once', async () => {
    const { session } = setup({ 'POST /token': tokenRoute() });
    const [a, b] = await Promise.all([session.refresh(fresh('a', 'r-a-1')), session.refresh(fresh('b', 'r-b-1'))]);
    expect(a.kind === 'refreshed' && a.session.user).toEqual({ id: 'a' });
    expect(a.kind === 'refreshed' && a.session.access_token).toBe('access-r-a-1');
    expect(b.kind === 'refreshed' && b.session.user).toEqual({ id: 'b' });
    expect(b.kind === 'refreshed' && b.session.access_token).toBe('access-r-b-1');
  });

  test('spends one refresh token once, for requests at the same time and ones that arrive late', async () => {
    const { session, id } = setup({ 'POST /token': tokenRoute() });
    const s = fresh('c', 'r-c-1');
    const [first, second] = await Promise.all([session.refresh(s), session.refresh(s)]);
    const late = await session.refresh(s);
    expect(id.callsTo('POST /token')).toHaveLength(1);
    for (const out of [first, second, late]) expect(out.kind === 'refreshed' && out.session.refresh_token).toBe('r-c-1-next');
  });

  test('tells a refused refresh token from an outage', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { session } = setup({
      'POST /token': (call) => (call.body.refresh_token === 'r-refused' ? { status: 400, body: { error: 'invalid_grant' } } : { status: 503 }),
    });
    expect((await session.refresh(fresh('d', 'r-refused'))).kind).toBe('expired');
    expect((await session.refresh(fresh('e', 'r-down'))).kind).toBe('unavailable');
    expect((await session.refresh(fresh('g', ''))).kind).toBe('expired');
    const offline = setup({}, { auth: { baseUrl: ID_URL, clientId: 'a', fetch: async () => { throw new TypeError('fetch failed'); } } });
    expect((await offline.session.refresh(fresh('f', 'r-offline'))).kind).toBe('unavailable');
  });

  test('a 429 from Lullaby is an outage, not a sign-out', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { session } = setup({ 'POST /token': { status: 429 } });
    expect((await session.refresh(fresh('h', 'r-h-1'))).kind).toBe('unavailable');
  });

  test('keeps Lullaby\'s absolute limit when the answer carries one, ignores a value that is not a date', async () => {
    const limit = T0 + 2 * HOUR;
    const a = setup({ 'POST /token': (call) => ({ status: 200, body: { access_token: 'n', refresh_token: 'n-r', expires_in: 900, refresh_absolute_expires_at: new Date(limit).toISOString() } }) });
    const ra = await a.session.refresh(fresh('i', 'r-i-1'));
    expect(ra.kind === 'refreshed' && ra.session.refresh_expires_at).toBe(limit);
    const b = setup({ 'POST /token': { status: 200, body: { access_token: 'n', refresh_token: 'n-r', expires_in: 900, refresh_absolute_expires_at: 'soon' } } });
    const rb = await b.session.refresh(fresh('j', 'r-j-1'));
    expect(rb.kind === 'refreshed' && rb.session.refresh_expires_at).toBeUndefined();
  });

  test('{ fresh } skips tokens cached a moment ago, so new claims arrive at once', async () => {
    let n = 0;
    const { session, id } = setup({ 'POST /token': (call) => ({ status: 200, body: { access_token: `access-${++n}`, refresh_token: call.body.refresh_token, expires_in: 900 } }) });
    const s = fresh('k', 'r-k-1');
    const first = await session.refresh(s);
    const cached = await session.refresh(s);
    expect(id.callsTo('POST /token')).toHaveLength(1);
    expect(cached.kind === 'refreshed' && cached.session.access_token).toBe(first.kind === 'refreshed' && first.session.access_token);
    const again = await session.refresh(s, { fresh: true });
    expect(id.callsTo('POST /token')).toHaveLength(2);
    expect(again.kind === 'refreshed' && again.session.access_token).toBe('access-2');
  });

  describe('a replaced refresh token keeps pointing at its successor', () => {
    test('for longer than the slowest request that can hold the old cookie, then forgets', async () => {
      const { session, clock } = setup({ 'POST /token': tokenRoute() });
      expect(session.recentRefreshMs).toBeGreaterThanOrEqual(300_000);
      const old = fresh('l', 'r-l-1');
      await session.refresh(old);
      clock.now += 200_000;
      expect((await session.unseal(valueOf(await session.cookieFor(old)))).refresh_token).toBe('r-l-1-next');
      clock.now += session.recentRefreshMs;
      expect((await session.unseal(valueOf(await session.cookieFor(old)))).refresh_token).toBe('r-l-1');
    });

    test('follows a chain A to B to C: a request that still holds A writes C and spends nothing', async () => {
      const { session, id } = setup({ 'POST /token': tokenRoute() });
      const a = fresh('m', 'r-m-1');
      await session.refresh(a);
      const second = await session.refresh({ ...a, refresh_token: 'r-m-1-next' });
      expect(second.kind === 'refreshed' && second.session.refresh_token).toBe('r-m-1-next-next');
      expect(id.callsTo('POST /token')).toHaveLength(2);
      const written = await session.unseal(valueOf(await session.cookieFor(a)));
      expect(written.refresh_token).toBe('r-m-1-next-next');
      expect(written.access_token).toBe('access-r-m-1-next');
      const late = await session.refresh(a);
      expect(id.callsTo('POST /token')).toHaveLength(2);
      expect(late.kind === 'refreshed' && late.session.refresh_token).toBe('r-m-1-next-next');
    });

    test('ends a chain that loops back (a server that keeps the same token)', async () => {
      const { session } = setup({ 'POST /token': (call) => ({ status: 200, body: { access_token: 'x', refresh_token: call.body.refresh_token, expires_in: 900 } }) });
      const s = fresh('n', 'r-n-1');
      await session.refresh(s);
      expect((await session.unseal(valueOf(await session.cookieFor(s)))).refresh_token).toBe('r-n-1');
    });

    test('{ fresh } spends the head of the chain, never a dead token', async () => {
      const { session, id } = setup({ 'POST /token': tokenRoute() });
      const a = fresh('o', 'r-o-1');
      await session.refresh(a);
      const out = await session.refresh(a, { fresh: true });
      expect(id.callsTo('POST /token').map((c) => c.body.refresh_token)).toEqual(['r-o-1', 'r-o-1-next']);
      expect(out.kind === 'refreshed' && out.session.refresh_token).toBe('r-o-1-next-next');
    });
  });
});

describe('cookieFor', () => {
  test('stamps activity, keeps the start, and sets Max-Age inside every cap', async () => {
    const { session, clock } = setup();
    clock.now = T0 + 10 * 60_000;
    const header = await session.cookieFor(base());
    const sealed = await session.unseal(valueOf(header));
    expect(sealed.active_at).toBe(clock.now);
    expect(sealed.started_at).toBe(T0);
    expect(maxAgeOf(header)).toBe(3600);
  });
});

describe('resolve: one call that reads, checks the caps, refreshes and says what to write', () => {
  test('no cookie: anonymous, nothing to write', async () => {
    const { session } = setup();
    expect(await session.resolve(new Request('http://app.test/'))).toEqual({ status: 'anonymous' });
  });

  test('a cookie that cannot be opened: anonymous, and the cookie is cleared', async () => {
    const { session } = setup();
    const out = await session.resolve(new Request('http://app.test/', { headers: { cookie: 'lullaby_test_session=junk' } }));
    expect(out).toEqual({ status: 'anonymous', setCookies: session.clear() });
  });

  test('a good session: ok with the access token, and nothing written while the stamp is recent', async () => {
    const { session, clock } = setup();
    clock.now = T0 + 60_000;
    const out = await session.resolve(await cookieRequest(session, base()));
    expect(out.status).toBe('ok');
    if (out.status !== 'ok') return;
    expect(out.accessToken).toBe(ACCESS);
    expect(out.session.user).toEqual({ id: 'doc-1', name: 'Dr Asha' });
    const res = await out.commit(new Response('x'));
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(await res.text()).toBe('x');
  });

  test('a stale stamp is written back on the response', async () => {
    const { session, clock } = setup();
    clock.now = T0 + 6 * 60_000;
    const out = await session.resolve(await cookieRequest(session, base()));
    if (out.status !== 'ok') throw new Error('not ok');
    const res = await out.commit(new Response(null, { status: 204 }));
    const set = res.headers.getSetCookie();
    expect(set).toHaveLength(1);
    expect((await session.unseal(valueOf(set[0]!))).active_at).toBe(clock.now);
    expect(res.status).toBe(204);
  });

  test('an access token near its end is refreshed first; the new tokens are written', async () => {
    const { session, clock } = setup({ 'POST /token': tokenRoute() });
    clock.now = T0 + 30_000;
    const out = await session.resolve(await cookieRequest(session, base({ expires_at: clock.now + 30_000 })));
    if (out.status !== 'ok') throw new Error('not ok');
    expect(out.accessToken).toBe('access-refresh-1');
    const res = await out.commit(new Response('x'));
    const sealed = await session.unseal(valueOf(res.headers.getSetCookie()[0]!));
    expect(sealed).toMatchObject({ access_token: 'access-refresh-1', refresh_token: 'refresh-1-next' });
  });

  test('a refused refresh ends the session: cookie cleared; an outage keeps it', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const expired = setup({ 'POST /token': { status: 400, body: { error: 'invalid_grant' } } });
    expired.clock.now = T0 + 30_000;
    const a = await expired.session.resolve(await cookieRequest(expired.session, base({ expires_at: 0 })));
    expect(a).toEqual({ status: 'ended', reason: 'expired', setCookies: expired.session.clear() });
    const down = setup({ 'POST /token': { status: 503 } });
    down.clock.now = T0 + 30_000;
    expect(await down.session.resolve(await cookieRequest(down.session, base({ expires_at: 0 })))).toEqual({ status: 'unavailable' });
  });

  test('past a cap: ended with the reason, cookie cleared, nothing refreshed', async () => {
    const { session, clock, id } = setup({ 'POST /token': tokenRoute() });
    clock.now = T0 + HOUR + 1000;
    expect(await session.resolve(await cookieRequest(session, base({ expires_at: 0 })))).toEqual({ status: 'ended', reason: 'idle', setCookies: session.clear() });
    clock.now = T0 + DAY + 1000;
    expect(await session.resolve(await cookieRequest(session, base({ active_at: T0 + DAY })))).toEqual({ status: 'ended', reason: 'absolute', setCookies: session.clear() });
    expect(id.calls).toHaveLength(0);
  });

  test('commit writes the NEWEST tokens when a parallel request refreshed while this one waited', async () => {
    const { session, clock } = setup({ 'POST /token': tokenRoute() });
    clock.now = T0 + 6 * 60_000;
    const data = base();
    const out = await session.resolve(await cookieRequest(session, data));
    if (out.status !== 'ok') throw new Error('not ok');
    // while this request waits on its backend call, another one with the same cookie refreshes
    await session.refresh({ ...data, expires_at: 0 });
    const res = await out.commit(new Response('x'));
    const sealed = await session.unseal(valueOf(res.headers.getSetCookie()[0]!));
    expect(sealed.refresh_token).toBe('refresh-1-next');
    expect(sealed.access_token).toBe('access-refresh-1');
  });

  test('commit writes even with a recent stamp when the tokens moved on', async () => {
    const { session, clock } = setup({ 'POST /token': tokenRoute() });
    clock.now = T0 + 60_000;
    const data = base();
    const out = await session.resolve(await cookieRequest(session, data));
    if (out.status !== 'ok') throw new Error('not ok');
    await session.refresh({ ...data, expires_at: 0 });
    expect((await out.commit(new Response('x'))).headers.getSetCookie()).toHaveLength(1);
  });

  test('forceRefresh() renews the tokens now (the API refused the access token) and commit writes them', async () => {
    const { session, clock } = setup({ 'POST /token': tokenRoute() });
    clock.now = T0 + 60_000;
    const out = await session.resolve(await cookieRequest(session, base()));
    if (out.status !== 'ok') throw new Error('not ok');
    expect(await out.forceRefresh()).toBe('refreshed');
    expect(out.accessToken).toBe('access-refresh-1');
    expect((await out.commit(new Response('x'))).headers.getSetCookie()).toHaveLength(1);
  });
});

describe('revoke', () => {
  test('ends the session at Lullaby by its refresh token with the hint, as RFC 7009 says', async () => {
    const { session, id } = setup({ 'POST /token/revoke': { status: 200 } });
    await session.revoke('r-9');
    const call = id.callsTo('POST /token/revoke')[0]!;
    expect(call.body).toEqual({ token: 'r-9', token_type_hint: 'refresh_token', client_id: 'test-app' });
  });

  test('accepts a session, follows the chain to the newest token, and does nothing with no token', async () => {
    const { session, id } = setup({ 'POST /token': tokenRoute(), 'POST /token/revoke': { status: 200 } });
    const s = base({ refresh_token: 'r-z-1', expires_at: 0 });
    await session.refresh(s);
    await session.revoke(s);
    expect(id.callsTo('POST /token/revoke')[0]!.body.token).toBe('r-z-1-next');
    await session.revoke(undefined);
    expect(id.callsTo('POST /token/revoke')).toHaveLength(1);
  });

  test('never throws: a failure is logged and the caller carries on', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    const { session } = setup({ 'POST /token/revoke': { status: 500 } });
    await expect(session.revoke('r-1')).resolves.toBeUndefined();
    const offline = setup({}, { auth: { baseUrl: ID_URL, clientId: 'a', fetch: async () => { throw new TypeError('down'); } } });
    await expect(offline.session.revoke('r-1')).resolves.toBeUndefined();
    expect(log).toHaveBeenCalled();
  });
});

describe('the cookie name in production (Minor 5)', () => {
  const secured = (options: Record<string, unknown> = {}) => setup({ 'POST /token': tokenRoute() }, { secure: true, hostPrefixSince: T0 + HOUR, ...options });
  const named = (header: string) => header.split('=')[0];
  const sealedRequest = async (session: ReturnType<typeof setup>['session'], name: string, data = base(), extra = '') =>
    new Request('http://app.test/x', { headers: { cookie: `${name}=${await session.seal(data)}${extra}` } });

  test('is __Host- prefixed when Secure: Secure, Path=/, no Domain', async () => {
    const { session } = secured();
    expect(session.cookieName).toBe('__Host-lullaby_test_session');
    const [header] = await session.create({ access_token: ACCESS, refresh_token: 'r', expires_in: 900 });
    expect(named(header!)).toBe('__Host-lullaby_test_session');
    expect(header).toContain('; Secure');
    expect(header).toContain('; Path=/');
    expect(header).not.toMatch(/Domain=/i);
  });

  test('every write also clears the old unprefixed name, so it cannot come back after sign-out', async () => {
    const { session } = secured();
    const written = await session.create({ access_token: ACCESS, refresh_token: 'r', expires_in: 900 });
    expect(written).toHaveLength(2);
    expect(written[1]).toMatch(/^lullaby_test_session=; HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=0$/);
    const cleared = session.clear();
    expect(cleared.map(named)).toEqual(['__Host-lullaby_test_session', 'lullaby_test_session']);
    expect(cleared.every((c) => /Max-Age=0$/.test(c))).toBe(true);
    expect((await session.cookieFor(base())).map(named)).toEqual(['__Host-lullaby_test_session', 'lullaby_test_session']);
  });

  test('without Secure (http dev) the name is the plain one and nothing extra is written', async () => {
    const { session } = setup({}, { secure: false });
    expect(session.cookieName).toBe('lullaby_test_session');
    expect(session.clear()).toHaveLength(1);
  });

  test('hostPrefix: false keeps the plain name in production', () => {
    expect(secured({ hostPrefix: false }).session.cookieName).toBe('lullaby_test_session');
    expect(secured({ hostPrefix: false }).session.clear()).toHaveLength(1);
  });

  test('a name that already starts with __Host- is not prefixed twice', () => {
    const { session } = secured({ cookieName: '__Host-mine' });
    expect(session.cookieName).toBe('__Host-mine');
    expect(session.clear()).toHaveLength(1);
  });

  test('a cookie under the old name still signs the person in (migration); commit moves it to the new name and clears the old', async () => {
    const { session, clock } = secured();
    clock.now = T0 + 60_000;
    const out = await session.resolve(await sealedRequest(session, 'lullaby_test_session'));
    expect(out.status).toBe('ok');
    if (out.status !== 'ok') return;
    const set = (await out.commit(new Response('x'))).headers.getSetCookie();
    expect(set.map(named)).toEqual(['__Host-lullaby_test_session', 'lullaby_test_session']);
  });

  test('a read of the old name with no new one gives the session; with both, the new name wins', async () => {
    const { session } = secured();
    const oldOnly = await sealedRequest(session, 'lullaby_test_session', base({ refresh_token: 'old' }));
    expect((await session.read(oldOnly))?.refresh_token).toBe('old');
    const both = await sealedRequest(session, '__Host-lullaby_test_session', base({ refresh_token: 'new' }), `; lullaby_test_session=${await session.seal(base({ refresh_token: 'old' }))}`);
    expect((await session.read(both))?.refresh_token).toBe('new');
  });

  test('the new name twice is refused (cookie tossing)', async () => {
    const { session } = secured();
    const value = await session.seal(base());
    const twice = new Request('http://app.test/x', { headers: { cookie: `__Host-lullaby_test_session=${value}; __Host-lullaby_test_session=${value}` } });
    expect(await session.read(twice)).toBeNull();
  });

  test('an unreadable cookie clears both names', async () => {
    const { session } = secured();
    const out = await session.resolve(new Request('http://app.test/x', { headers: { cookie: 'lullaby_test_session=junk' } }));
    expect(out).toEqual({ status: 'anonymous', setCookies: session.clear() });
    expect((out as { setCookies: string[] }).setCookies).toHaveLength(2);
  });
});

describe('the old cookie name is time-boxed (a sibling subdomain cannot plant it)', () => {
  const CUTOFF = T0 + HOUR;
  const OLD = 'lullaby_test_session';
  const secured = (options: Record<string, unknown> = {}) =>
    setup({ 'POST /token': tokenRoute() }, { secure: true, hostPrefixSince: CUTOFF, idleSeconds: 7 * 86_400, absoluteSeconds: 7 * 86_400, ...options });
  const oldRequest = async (session: ReturnType<typeof setup>['session'], data: WebSessionData) =>
    new Request('http://app.test/x', { headers: { cookie: `${OLD}=${await session.seal(data)}` } });
  const clears = (setCookies: string[] | undefined) => (setCookies ?? []).filter((c) => c.startsWith(`${OLD}=;`));

  test('a value minted after the switch is refused under the old name: signed out, the old name cleared', async () => {
    const { session, clock } = secured();
    clock.now = CUTOFF + 5_000;
    const planted = await oldRequest(session, base({ started_at: CUTOFF + 1_000, active_at: CUTOFF + 1_000 }));
    expect(await session.read(planted)).toBeNull();
    const out = await session.resolve(planted);
    expect(out.status).toBe('anonymous');
    expect(clears((out as { setCookies?: string[] }).setCookies)).toHaveLength(1);
  });

  test('the refusal clears the old name with and without Domain when the app names its parent domain', async () => {
    const { session, clock } = secured({ cookieParentDomain: '.lullaby.test' });
    clock.now = CUTOFF + 5_000;
    const out = await session.resolve(await oldRequest(session, base({ started_at: CUTOFF + 1_000 })));
    const set = clears((out as { setCookies?: string[] }).setCookies);
    expect(set).toHaveLength(2);
    expect(set.filter((c) => /Domain=\.lullaby\.test/i.test(c))).toHaveLength(1);
    expect(set.filter((c) => !/Domain=/i.test(c))).toHaveLength(1);
    expect(set.every((c) => /Max-Age=0/.test(c))).toBe(true);
    // clear() and every write say the same
    expect(clears(session.clear())).toHaveLength(2);
    expect(clears(await session.cookieFor(base()))).toHaveLength(2);
    expect(clears(session.clear()).filter((c) => /Domain=/i.test(c))).toHaveLength(1);
  });

  test('without a parent domain only the host-only clear is written', () => {
    expect(clears(secured().session.clear())).toHaveLength(1);
  });

  test('a value minted before the switch is accepted once and rewritten under __Host-', async () => {
    const { session, clock } = secured();
    clock.now = CUTOFF + 60_000;
    const out = await session.resolve(await oldRequest(session, base({ started_at: CUTOFF - 5_000, active_at: CUTOFF })));
    expect(out.status).toBe('ok');
    if (out.status !== 'ok') return;
    const set = (await out.commit(new Response('x'))).headers.getSetCookie();
    expect(set[0]).toMatch(/^__Host-lullaby_test_session=[A-Za-z0-9_-]+;/);
    expect(clears(set)).toHaveLength(1);
    // the rewritten cookie keeps the original start: it is not a fresh 24 hours
    const moved = new Request('http://app.test/x', { headers: { cookie: set[0]!.split(';')[0]! } });
    expect((await session.read(moved))?.started_at).toBe(CUTOFF - 5_000);
  });

  test('a value with no started_at is refused under the old name', async () => {
    const { session, clock } = secured();
    clock.now = CUTOFF + 1_000;
    const { started_at: _s, ...unstamped } = base();
    expect(await session.read(await oldRequest(session, unstamped))).toBeNull();
  });

  test('after cutoff + 24 h nothing passes under the old name, however old', async () => {
    const { session, clock } = secured();
    const request = await oldRequest(session, base({ started_at: CUTOFF - 5_000, active_at: CUTOFF }));
    clock.now = CUTOFF + DAY - 1_000;
    expect(await session.read(request)).not.toBeNull();
    clock.now = CUTOFF + DAY + 1_000;
    expect(await session.read(request)).toBeNull();
    expect((await session.resolve(request)).status).toBe('anonymous');
  });

  test('the cutoff may be a function', async () => {
    const { session, clock } = secured({ hostPrefixSince: () => CUTOFF });
    clock.now = CUTOFF + 1_000;
    expect(await session.read(await oldRequest(session, base({ started_at: CUTOFF - 1 })))).not.toBeNull();
    expect(await session.read(await oldRequest(session, base({ started_at: CUTOFF })))).toBeNull();
  });

  test('legacyNameFallback: false refuses every old-name value and needs no cutoff', async () => {
    const { session, clock } = setup({}, { secure: true, legacyNameFallback: false });
    clock.now = T0 + 60_000;
    const request = await oldRequest(session, base());
    expect(await session.read(request)).toBeNull();
    const out = await session.resolve(request);
    expect(out.status).toBe('anonymous');
    expect(clears((out as { setCookies?: string[] }).setCookies)).toHaveLength(1);
  });

  test('the new name still wins over a planted old one', async () => {
    const { session, clock } = secured();
    clock.now = CUTOFF + 5_000;
    const planted = await session.seal(base({ refresh_token: 'planted', started_at: CUTOFF + 1_000 }));
    const request = new Request('http://app.test/x', { headers: { cookie: `__Host-lullaby_test_session=${await session.seal(base({ refresh_token: 'mine' }))}; ${OLD}=${planted}` } });
    expect((await session.read(request))?.refresh_token).toBe('mine');
  });

  test('the fallback is on in production, so it needs a cutoff: no silent default', () => {
    expect(() => setup({}, { secure: true })).toThrow(/hostPrefixSince/);
    expect(() => setup({}, { secure: true, hostPrefixSince: Number.NaN })).toThrow(/hostPrefixSince/);
    // nothing to fall back to where the name is not prefixed
    expect(() => setup({}, { secure: false })).not.toThrow();
    expect(() => setup({}, { secure: true, hostPrefix: false })).not.toThrow();
  });

  test('a cutoff in the future (wrong units, a typo) is refused at construction, and a function that returns one reads nothing under the old name', async () => {
    expect(() => setup({}, { secure: true, hostPrefixSince: T0 * 1000 })).toThrow(/hostPrefixSince/);
    expect(() => setup({}, { secure: true, hostPrefixSince: T0 + 2 * 86_400_000 })).toThrow(/hostPrefixSince/);
    const { session, clock } = secured({ hostPrefixSince: () => clock.now + 2 * 86_400_000 });
    const old = await session.seal(base({ refresh_token: 'old', started_at: clock.now - 1_000 }));
    const request = new Request('http://app.test/x', { headers: { cookie: `${OLD}=${old}` } });
    expect(await session.read(request)).toBeNull();
  });
});

describe('unseal checks the shape of the session', () => {
  test('a sealed value that is not a session is refused, as read() refuses it', async () => {
    const { session } = setup();
    await expect(session.unseal(await session.seal({ hello: 1 } as unknown as WebSessionData))).rejects.toBeInstanceOf(SealError);
    await expect(session.unseal(await session.seal(null as unknown as WebSessionData))).rejects.toBeInstanceOf(SealError);
    expect((await session.unseal(await session.seal(base()))).refresh_token).toBe('refresh-1');
  });

  test('sealerFor refuses the session purpose and an empty name', () => {
    const { session } = setup();
    expect(() => session.sealerFor('session')).toThrow();
    expect(() => session.sealerFor('')).toThrow();
    expect(() => session.sealerFor('passkey-mfa')).not.toThrow();
  });
});

describe('a refresh that fails (Minor 3)', () => {
  test('forceRefresh says what happened: refreshed, expired (Lullaby refused) or unavailable', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const run = async (route: Answer) => {
      const { session, clock } = setup({ 'POST /token': route });
      clock.now = T0 + 60_000;
      const out = await session.resolve(await cookieRequest(session, base()));
      if (out.status !== 'ok') throw new Error('not ok');
      return out.forceRefresh();
    };
    expect(await run({ status: 200, body: { access_token: 'a2', refresh_token: 'r2', expires_in: 900 } })).toBe('refreshed');
    expect(await run({ status: 400, body: { error: 'invalid_grant', error_description: 'gone' } })).toBe('expired');
    expect(await run({ status: 503 })).toBe('unavailable');
  });
});
