import { describe, expect, test } from 'vitest';

import { AuthApiError, errorFromResponse } from '../src';

describe('AuthApiError tells the four body shapes and the empty body apart', () => {
  test('nested: {"error": {code, message}}', () => {
    const e = new AuthApiError({
      status: 429,
      body: { error: { code: 'rate_limited', message: 'Slow down', retry_after_seconds: 30 } },
    });
    expect(e.kind).toBe('nested');
    expect(e.code).toBe('rate_limited');
    expect(e.message).toBe('Slow down');
    expect(e.retryAfterSeconds).toBe(30);
  });

  test('coded: {"error": code, "message": text, ...fields}', () => {
    const e = new AuthApiError({
      status: 410,
      body: { error: 'cursor_expired', message: 'Too old', oldest_available: '2026-01-01T00:00:00Z' },
    });
    expect(e.kind).toBe('coded');
    expect(e.code).toBe('cursor_expired');
    expect(e.message).toBe('Too old');
    expect(e.fields).toEqual({ oldest_available: '2026-01-01T00:00:00Z' });
  });

  test('oauth: {"error": code, "error_description": text}', () => {
    const e = new AuthApiError({
      status: 400,
      body: { error: 'invalid_grant', error_description: 'The code expired' },
    });
    expect(e.kind).toBe('oauth');
    expect(e.code).toBe('invalid_grant');
    expect(e.description).toBe('The code expired');
    expect(e.message).toBe('The code expired');
  });

  test('plain: {"error": message} has a message and no code', () => {
    const e = new AuthApiError({ status: 401, body: { error: 'Invalid refresh token' } });
    expect(e.kind).toBe('plain');
    expect(e.code).toBeUndefined();
    expect(e.message).toBe('Invalid refresh token');
  });

  test('empty: no body at all, and Retry-After is read from the header', async () => {
    const res = new Response(null, { status: 429, headers: { 'Retry-After': '12' } });
    const e = await errorFromResponse(res);
    expect(e.kind).toBe('empty');
    expect(e.status).toBe(429);
    expect(e.retryAfterSeconds).toBe(12);
    expect(e.message).toBe('Request failed with status 429');
  });

  test('a body that is not JSON, or JSON of no known shape, is unknown', async () => {
    const html = await errorFromResponse(new Response('<html>bad gateway</html>', { status: 502 }));
    expect(html.kind).toBe('unknown');
    expect(html.body).toBe('<html>bad gateway</html>');
    expect(new AuthApiError({ status: 500, body: { detail: 'x' } }).kind).toBe('unknown');
    expect(new AuthApiError({ status: 500, body: [1, 2] }).kind).toBe('unknown');
  });

  test('token_stale is recognised in the gateway envelope', () => {
    const e = new AuthApiError({
      status: 401,
      body: { error: { code: 'token_stale', message: 'refresh' } },
    });
    expect(e.isTokenStale).toBe(true);
    expect(new AuthApiError({ status: 403, body: e.body }).isTokenStale).toBe(false);
  });
});

describe('isTokenRefusal', () => {
  test('an empty 401, the bare-error filler {"error":"Unauthorized"} and token_stale are token refusals', () => {
    expect(new AuthApiError({ status: 401 }).isTokenRefusal).toBe(true);
    expect(new AuthApiError({ status: 401, body: { error: 'Unauthorized' } }).isTokenRefusal).toBe(true);
    expect(
      new AuthApiError({ status: 401, body: { error: 'unauthorized', message: 'Unauthorized' } }).isTokenRefusal,
    ).toBe(true);
    // A 401 with its own code answers the request: a wrong password is not a stale token.
    expect(
      new AuthApiError({ status: 401, body: { error: 'invalid_credentials', message: 'Invalid credentials' } })
        .isTokenRefusal,
    ).toBe(false);
    expect(
      new AuthApiError({ status: 401, body: { error: 'unauthorized', message: 'Unauthorized', detail: 'x' } })
        .isTokenRefusal,
    ).toBe(false);
    expect(new AuthApiError({ status: 401, body: { error: 'token_stale', message: 'stale' } }).isTokenRefusal).toBe(true);
  });
  test('a 401 with an answer, or another status, is not', () => {
    expect(new AuthApiError({ status: 401, body: { error: 'Invalid code' } }).isTokenRefusal).toBe(false);
    expect(new AuthApiError({ status: 401, body: { error: 'Unauthorized', detail: 'x' } }).isTokenRefusal).toBe(false);
    expect(new AuthApiError({ status: 403, body: { error: 'Unauthorized' } }).isTokenRefusal).toBe(false);
  });
});
