import { describe, expect, test } from 'vitest';

import { createSecurityApi, SecurityApiError } from '../../src/ui';
import { BASE, fakeBff } from './fake-bff';

const api = (routes: Parameters<typeof fakeBff>[0]) => {
  const bff = fakeBff(routes);
  return { bff, api: createSecurityApi({ fetch: bff.fetch }) };
};

describe('the BFF client', () => {
  test('talks only to the base path, with the cookie, as JSON', async () => {
    const { bff, api: a } = api({ 'POST /password': { body: { ok: true, warnings: [] } } });
    await a.changePassword({ current_password: 'a', new_password: 'b' });
    const call = bff.calls[0]!;
    expect(call.url).toBe(`${BASE}/password`);
    expect(call.method).toBe('POST');
    expect(call.credentials).toBe('same-origin');
    expect(call.headers['content-type']).toBe('application/json');
    expect(call.body).toEqual({ current_password: 'a', new_password: 'b' });
  });

  test('the base path is the app\'s to set; a trailing slash is fine', async () => {
    const bff = fakeBff({});
    const a = createSecurityApi({ basePath: '/account/api/', fetch: bff.fetch });
    await a.sessions().catch(() => undefined);
    expect(bff.calls[0]!.url).toBe('/account/api/sessions');
  });

  test('reads: session, sessions, totp, backup codes, passkeys, activity with its paging', async () => {
    const { bff, api: a } = api({
      'GET /session': { body: { authenticated: true, user: { id: 'u' } } },
      'GET /sessions': { body: { sessions: [] } },
      'GET /totp': { body: { enabled: false, has_backup_codes: false, backup_codes_remaining: 0 } },
      'GET /passkeys': { body: { passkeys: [] } },
      'GET /activity': { body: { events: [], next_cursor: null, total: 0 } },
    });
    expect(await a.session()).toEqual({ authenticated: true, user: { id: 'u' } });
    expect(await a.sessions()).toEqual([]);
    expect((await a.totp()).enabled).toBe(false);
    expect(await a.passkeys()).toEqual([]);
    await a.activity({ limit: 20, before: 'c1' });
    expect(bff.calls.at(-1)!.url).toBe(`${BASE}/activity?limit=20&before=c1`);
    await a.activity();
    expect(bff.calls.at(-1)!.url).toBe(`${BASE}/activity`);
  });

  test('revoking one device puts its id in the path, encoded', async () => {
    const { bff, api: a } = api({ 'DELETE /sessions/s%2F1': { body: { ok: true } } });
    await a.revokeSession('s/1');
    expect(bff.calls[0]!.url).toBe(`${BASE}/sessions/s%2F1`);
    expect(bff.calls[0]!.method).toBe('DELETE');
  });

  test('the step-up proof goes in X-Lullaby-Step-Up on setup', async () => {
    const { bff, api: a } = api({ 'POST /totp/setup': { body: { qr_code: '', qr_uri: '', secret: 'S' } } });
    await a.totpSetup({ stepUpProof: 'spt_abc' });
    expect(bff.calls[0]!.headers['x-lullaby-step-up']).toBe('spt_abc');
    expect(bff.calls[0]!.body).toEqual({});
    await a.totpSetup({ code: '123456' });
    expect(bff.calls[1]!.headers['x-lullaby-step-up']).toBeUndefined();
    expect(bff.calls[1]!.body).toEqual({ code: '123456' });
  });

  test('a refusal is a SecurityApiError with status, code and the sentence', async () => {
    const { api: a } = api({ 'POST /password': { status: 400, body: { error: 'That password is wrong.', code: 'wrong_password' } } });
    const error = await a.changePassword({ current_password: 'a', new_password: 'b' }).catch((e) => e);
    expect(error).toBeInstanceOf(SecurityApiError);
    expect(error).toMatchObject({ status: 400, code: 'wrong_password', message: 'That password is wrong.' });
  });

  test('keeps Retry-After', async () => {
    const { api: a } = api({ 'POST /password': { status: 429, body: { error: 'Slow down.' }, headers: { 'retry-after': '30' } } });
    const error = await a.changePassword({ current_password: 'a', new_password: 'b' }).catch((e) => e);
    expect(error.retryAfterSeconds).toBe(30);
  });

  test('a network failure is status 0, code network, with a plain sentence', async () => {
    const a = createSecurityApi({ fetch: (async () => { throw new TypeError('Failed to fetch'); }) as typeof fetch });
    const error = await a.sessions().catch((e) => e);
    expect(error).toMatchObject({ name: 'SecurityApiError', status: 0, code: 'network' });
    expect(error.message).not.toContain('Failed to fetch');
  });

  test('an answer that is not JSON still gives a sentence', async () => {
    const a = createSecurityApi({ fetch: (async () => new Response('<html>bad gateway</html>', { status: 502 })) as typeof fetch });
    const error = await a.sessions().catch((e) => e);
    expect(error).toMatchObject({ status: 502 });
    expect(typeof error.message).toBe('string');
    expect(error.message).not.toContain('<html>');
  });

  test('step-up: send a code, complete with a code', async () => {
    const { bff, api: a } = api({
      'POST /step-up/otp': { body: { channel: 'sms', destination_hint: '••90', request_id: 'r' } },
      'POST /step-up': { body: { proof: 'spt_x', expires_in: 300, purpose: 'factor_enrol' } },
    });
    expect((await a.stepUpOtp()).request_id).toBe('r');
    expect(await a.stepUp({ purpose: 'factor_enrol', method: 'totp', code: '123456' })).toEqual({ proof: 'spt_x', expires_in: 300, purpose: 'factor_enrol' });
    expect(bff.calls[1]!.body).toEqual({ purpose: 'factor_enrol', method: 'totp', code: '123456' });
  });
});

describe('step-up on the actions that will need it (M2)', () => {
  const proof = 'spt_' + 'a'.repeat(43);
  test('each of the five takes a proof and sends it as X-Lullaby-Step-Up; none sends one by default', async () => {
    const { bff, api: a } = api({
      'POST /sessions/revoke-others': { body: { revoked_count: 1 } },
      'POST /password': { body: { ok: true } },
      'POST /totp/disable': { body: { disabled: true } },
      'POST /backup-codes/regenerate': { body: { codes: [] } },
      'DELETE /passkeys/p-1': { body: { ok: true } },
    });
    await a.revokeOthers({ stepUpProof: proof });
    await a.changePassword({ current_password: 'a', new_password: 'b', stepUpProof: proof });
    await a.totpDisable('123456', { stepUpProof: proof });
    await a.regenerateBackupCodes({ stepUpProof: proof });
    await a.removePasskey('p-1', { stepUpProof: proof });
    expect(bff.calls.map((c) => c.headers['x-lullaby-step-up'])).toEqual([proof, proof, proof, proof, proof]);
    expect(bff.calls[1]!.body).toEqual({ current_password: 'a', new_password: 'b' });
    await a.revokeOthers();
    await a.totpDisable('1');
    expect(bff.calls.slice(5).every((c) => c.headers['x-lullaby-step-up'] === undefined)).toBe(true);
  });

  test('a refusal carries the purpose the server named', async () => {
    const { api: a } = api({ 'POST /totp/disable': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose: 'mfa_change' } } });
    expect(await a.totpDisable('1').catch((e) => e)).toMatchObject({ status: 403, code: 'step_up_required', purpose: 'mfa_change' });
  });
});
