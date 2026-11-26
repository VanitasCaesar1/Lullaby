import { afterEach, describe, expect, test, vi } from 'vitest';

import { createOauthBinding } from '../../src/web';

afterEach(() => vi.unstubAllEnvs());

const withCookie = (cookie: string) => new Request('http://app.test/callback', { headers: { cookie } });

describe('the OAuth binding cookie in production (Secure)', () => {
  const binding = () => createOauthBinding({ name: 'lullaby_app_oauth', secure: true });

  test('is __Host- prefixed: Path=/, Secure, HttpOnly, SameSite=Lax, no Domain', () => {
    const b = binding();
    expect(b.cookieName).toBe('__Host-lullaby_app_oauth');
    for (const header of [b.header('b-1'), b.clear()]) {
      expect(header).toMatch(/^__Host-lullaby_app_oauth=/);
      expect(header).toMatch(/; Secure/);
      expect(header).toMatch(/; HttpOnly/);
      expect(header).toMatch(/; SameSite=Lax/);
      expect(header).toMatch(/; Path=\/(;|$)/);
      expect(header).not.toMatch(/Domain/i);
    }
    expect(b.header('b-1')).toContain('Max-Age=600');
    expect(b.clear()).toContain('Max-Age=0');
  });

  test('does not read the plain-named cookie a sibling subdomain could have tossed', () => {
    const b = binding();
    expect(b.read(withCookie('lullaby_app_oauth=tossed'))).toBeUndefined();
    expect(b.read(withCookie('lullaby_app_oauth=tossed; __Host-lullaby_app_oauth=mine'))).toBe('mine');
  });
});

describe('the OAuth binding cookie in dev (not Secure)', () => {
  test('keeps the plain name, no Secure, a path of the sign-in routes', () => {
    const b = createOauthBinding({ name: 'lullaby_app_oauth', secure: false, devPath: '/api/auth' });
    expect(b.cookieName).toBe('lullaby_app_oauth');
    expect(b.header('b-1')).toMatch(/^lullaby_app_oauth=b-1;/);
    expect(b.header('b-1')).not.toMatch(/Secure/);
    expect(b.header('b-1')).toContain('Path=/api/auth');
  });

  test('Secure defaults to NODE_ENV=production', () => {
    vi.stubEnv('NODE_ENV', 'production');
    expect(createOauthBinding({ name: 'x_oauth' }).cookieName).toBe('__Host-x_oauth');
    vi.stubEnv('NODE_ENV', 'development');
    expect(createOauthBinding({ name: 'x_oauth' }).cookieName).toBe('x_oauth');
  });
});

describe('reading and comparing', () => {
  const b = createOauthBinding({ name: 'lullaby_app_oauth', secure: false });

  test('reads one cookie among others', () => {
    expect(b.read(withCookie('a=1; lullaby_app_oauth=b-1; c=2'))).toBe('b-1');
  });

  test('refuses a name that appears more than once (cookie tossing), whichever order', () => {
    expect(b.read(withCookie('lullaby_app_oauth=attacker; lullaby_app_oauth=mine'))).toBeUndefined();
    expect(b.read(withCookie('lullaby_app_oauth=mine; a=1; lullaby_app_oauth=attacker'))).toBeUndefined();
    expect(b.read(withCookie('lullaby_app_oauth=same; lullaby_app_oauth=same'))).toBeUndefined();
  });

  test('is undefined with no cookie', () => {
    expect(b.read(new Request('http://app.test/'))).toBeUndefined();
  });

  test('same() compares non-empty equal strings only', () => {
    expect(b.same('abc', 'abc')).toBe(true);
    expect(b.same('abc', 'abd')).toBe(false);
    expect(b.same('abc', 'ab')).toBe(false);
    expect(b.same('', '')).toBe(false);
    expect(b.same(undefined, 'abc')).toBe(false);
    expect(b.same('abc', undefined)).toBe(false);
    expect(b.same(5, '5')).toBe(false);
  });

  test('start() makes a random value and the cookie that holds it', () => {
    const a = b.start();
    const c = b.start();
    expect(a.value).not.toBe(c.value);
    expect(a.value.length).toBeGreaterThanOrEqual(32);
    expect(a.setCookie).toContain(`lullaby_app_oauth=${a.value}`);
  });
});
