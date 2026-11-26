import { describe, expect, test, vi } from 'vitest';

import { AuthApiError } from '../../src';
import { ask, guarded, refusal, refusedWith, retryAfterHeaders, TOO_MANY } from '../../src/web';

const settled = (status: number, error?: unknown, data?: unknown) => ({
  data,
  error,
  response: new Response(null, { status }),
});

describe('ask', () => {
  test('a success is { ok, data, status }', async () => {
    expect(await ask(async () => settled(200, undefined, { a: 1 }))).toEqual({ ok: true, data: { a: 1 }, status: 200 });
  });

  test('a refusal is an AuthApiError, whatever its body shape', async () => {
    const out = await ask(async () => settled(400, { error: 'otp_invalid', message: 'Wrong code' }));
    expect(out.ok).toBe(false);
    if (out.ok) return;
    expect(out.error).toBeInstanceOf(AuthApiError);
    expect(out.error.status).toBe(400);
    expect(out.error.code).toBe('otp_invalid');
  });

  test('an AuthApiError that the client already made is kept', async () => {
    const error = new AuthApiError({ status: 429, body: { error: { code: 'rate', message: 'slow' } }, retryAfterSeconds: 7 });
    const out = await ask(async () => settled(429, error));
    expect(out.ok === false && out.error).toBe(error);
  });

  test('a network failure (no response) is a 502 auth_unreachable', async () => {
    const out = await ask(async () => ({ error: new TypeError('fetch failed'), response: undefined }));
    expect(out.ok === false && out.error.status).toBe(502);
    expect(out.ok === false && out.error.code).toBe('auth_unreachable');
  });

  test('a thrown error is a 502 too, and a thrown AuthApiError is kept', async () => {
    const down = await ask(async () => {
      throw new TypeError('boom');
    });
    expect(down.ok === false && down.error.status).toBe(502);
    const refused = new AuthApiError({ status: 401, body: undefined });
    const out = await ask(async () => {
      throw refused;
    });
    expect(out.ok === false && out.error).toBe(refused);
  });
});

describe('refusal', () => {
  test('is { error: string } with the status Treato ID gave', async () => {
    const res = refusal(new AuthApiError({ status: 401, body: { error: 'x' } }), { fallback: 'Sign in again.' });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'Sign in again.' });
  });

  test('says Treato ID\'s own sentence only when asked, and carries a code', async () => {
    const error = new AuthApiError({ status: 400, body: { error: 'otp_invalid', message: 'That code is wrong.' } });
    expect(await refusal(error, { fallback: 'Try again.' }).json()).toEqual({ error: 'Try again.' });
    expect(await refusal(error, { fallback: 'Try again.', upstream: true, code: 'otp' }).json()).toEqual({ error: 'That code is wrong.', code: 'otp' });
  });

  test('a 429 says the same thing every time and keeps Retry-After', async () => {
    const res = refusal(new AuthApiError({ status: 429, body: undefined, retryAfterSeconds: 30 }), { fallback: 'x' });
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('30');
    expect((await res.json()).error).toBe(TOO_MANY);
  });

  test('a status outside 4xx/5xx becomes 502; byStatus replaces the sentence; extra fields ride along', async () => {
    expect(refusal(new AuthApiError({ status: 302, body: undefined }), { fallback: 'x' }).status).toBe(502);
    const res = refusal(new AuthApiError({ status: 403, body: undefined }), { fallback: 'x', byStatus: { 403: 'Not yours.' }, extra: { needs_proof: true } });
    expect(await res.json()).toEqual({ error: 'Not yours.', needs_proof: true });
  });

  test('retryAfterHeaders only when Treato ID sent one', () => {
    expect(retryAfterHeaders({ ok: false, error: new AuthApiError({ status: 429, body: undefined, retryAfterSeconds: 9 }) })).toEqual({ 'Retry-After': '9' });
    expect(retryAfterHeaders({ ok: false, error: new AuthApiError({ status: 400, body: undefined }) })).toEqual({});
    expect(retryAfterHeaders({ ok: true, data: 1, status: 200 })).toEqual({});
  });
});

describe('refusedWith', () => {
  test('matches the code of a coded body and the text of a plain one', () => {
    expect(refusedWith(new AuthApiError({ status: 403, body: { error: 'step_up_required', message: 'x' } }), 'step_up_required')).toBe(true);
    expect(refusedWith(new AuthApiError({ status: 403, body: { error: 'step_up_required' } }), 'step_up_required')).toBe(true);
    expect(refusedWith(new AuthApiError({ status: 403, body: { error: 'other' } }), 'step_up_required')).toBe(false);
  });
});

describe('guarded', () => {
  test('an unexpected throw is a 500 with the sentence, never a stack trace', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const res = await guarded('Something went wrong.', async () => {
      throw new Error('secret detail');
    });
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: 'Something went wrong.' });
  });
});
