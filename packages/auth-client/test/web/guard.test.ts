import { describe, expect, test } from 'vitest';

import { crossOriginRefusal, guardRefusal, isSameOrigin, publicHost, routedPath } from '../../src/web';

const req = (method: string, path: string, headers: Record<string, string> = {}, body?: BodyInit) =>
  new Request(`http://app.test${path}`, { method, headers, body });

describe('same-origin guard', () => {
  test('reads pass whatever they say', () => {
    expect(isSameOrigin(req('GET', '/x', { origin: 'https://evil.example' }))).toBe(true);
    expect(isSameOrigin(req('HEAD', '/x', { origin: 'https://evil.example' }))).toBe(true);
    expect(isSameOrigin(req('OPTIONS', '/x', { origin: 'https://evil.example' }))).toBe(true);
  });

  test.each(['POST', 'PUT', 'PATCH', 'DELETE'])('%s with a foreign Origin is refused', (method) => {
    expect(isSameOrigin(req(method, '/x', { origin: 'https://evil.example' }))).toBe(false);
  });

  test('the Origin of this host passes, the opaque and junk ones do not', () => {
    expect(isSameOrigin(req('POST', '/x', { origin: 'http://app.test' }))).toBe(true);
    expect(isSameOrigin(req('POST', '/x', { origin: 'null' }))).toBe(false);
    expect(isSameOrigin(req('POST', '/x', { origin: 'not a url' }))).toBe(false);
  });

  test('without an Origin, Sec-Fetch-Site decides: cross-site and same-site (a sibling subdomain) are refused', () => {
    expect(isSameOrigin(req('POST', '/x', { 'sec-fetch-site': 'cross-site' }))).toBe(false);
    expect(isSameOrigin(req('POST', '/x', { 'sec-fetch-site': 'same-site' }))).toBe(false);
    expect(isSameOrigin(req('POST', '/x', { 'sec-fetch-site': 'same-origin' }))).toBe(true);
    expect(isSameOrigin(req('POST', '/x', { 'sec-fetch-site': 'none' }))).toBe(true);
  });

  test('no Origin and no Sec-Fetch-Site is not a browser page: it passes, and Referer is never consulted', () => {
    expect(isSameOrigin(req('POST', '/x'))).toBe(true);
    expect(isSameOrigin(req('POST', '/x', { referer: 'https://evil.example/page' }))).toBe(true);
  });

  test('compares with the public host a proxy forwards, not the server\'s own address', () => {
    const request = new Request('http://10.0.0.5:3000/x', {
      method: 'POST',
      headers: { origin: 'https://app.treatoapp.com', 'x-forwarded-host': 'app.treatoapp.com' },
    });
    expect(publicHost(request)).toBe('app.treatoapp.com');
    expect(isSameOrigin(request)).toBe(true);
  });

  test('the refusal is a 403 { error, code: CROSS_ORIGIN } that is not cached', async () => {
    const res = crossOriginRefusal(req('POST', '/x', { origin: 'https://evil.example' }));
    expect(res?.status).toBe(403);
    expect(res?.headers.get('cache-control')).toBe('no-store');
    expect(await res?.json()).toEqual({ error: expect.any(String), code: 'CROSS_ORIGIN' });
    expect(crossOriginRefusal(req('POST', '/x', { origin: 'http://app.test' }))).toBeNull();
  });
});

describe('routedPath', () => {
  test.each([
    ['/%61pi/auth/logout', '/api/auth/logout'],
    ['/api/%61uth/logout', '/api/auth/logout'],
    ['/%2561pi/auth', '/%2561pi/auth'],
    ['//api/auth/logout', '/api/auth/logout'],
    ['/API//Auth/logout', '/api/auth/logout'],
    ['/%41pi/%41uth/x', '/api/auth/x'],
  ])('%s is %s', (raw, expected) => {
    expect(routedPath(new Request(`http://app.test${raw}`))).toBe(expected);
  });
});

describe('guardRefusal', () => {
  const opts = { jsonOnlyPrefixes: ['/api/auth'] };

  test('refuses a foreign Origin on a state change to any path', async () => {
    for (const path of ['/dashboard', '/api/auth/password', '/%61pi/auth/password']) {
      const res = guardRefusal(req('POST', path, { origin: 'https://evil.example' }), opts);
      expect(res?.status, path).toBe(403);
    }
  });

  test('does not touch reads', () => {
    expect(guardRefusal(req('GET', '/api/auth/me', { origin: 'https://evil.example' }), opts)).toBeNull();
  });

  test.each(['text/plain', 'text/plain;charset=UTF-8', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x'])(
    'a body sent as %s under the JSON prefix is a 415',
    async (type) => {
      const res = guardRefusal(req('POST', '/api/auth/password', { 'content-type': type }, '{}'), opts);
      expect(res?.status).toBe(415);
      expect(await res?.json()).toEqual({ error: expect.any(String), code: 'UNSUPPORTED_MEDIA_TYPE' });
    },
  );

  test('the JSON rule applies however the path is written', () => {
    for (const path of ['/%61pi/auth/password', '/API/AUTH/password', '/api//auth/password']) {
      expect(guardRefusal(req('POST', path, { 'content-type': 'text/plain' }, '{}'), opts)?.status, path).toBe(415);
    }
  });

  test('takes JSON (with a charset, any case) and a call with no body', () => {
    for (const type of ['application/json', 'application/json; charset=utf-8', 'Application/JSON']) {
      expect(guardRefusal(req('POST', '/api/auth/password', { 'content-type': type }, '{}'), opts), type).toBeNull();
    }
    expect(guardRefusal(req('POST', '/api/auth/logout'), opts)).toBeNull();
    expect(guardRefusal(req('POST', '/api/auth/logout', { 'content-length': '0' }), opts)).toBeNull();
  });

  test('a body with no content type at all is refused', () => {
    const request = new Request('http://app.test/api/auth/password', { method: 'POST', headers: { 'content-length': '2' }, body: new Blob(['{}']) });
    request.headers.delete('content-type');
    expect(guardRefusal(request, opts)?.status).toBe(415);
  });

  test('leaves other prefixes alone (uploads are multipart)', () => {
    expect(guardRefusal(req('POST', '/api/files', { 'content-type': 'multipart/form-data; boundary=x' }, 'x'), opts)).toBeNull();
  });
});
